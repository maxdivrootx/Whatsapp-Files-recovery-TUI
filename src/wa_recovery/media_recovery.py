"""Cache scanning, WhatsApp media download + HKDF/AES-CBC decryption, and manifest output."""

from __future__ import annotations

import base64
import gzip
import hashlib
import hmac
import json
import mimetypes
import re
import zlib
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path
from typing import Callable
from zoneinfo import ZoneInfo

import brotli
import requests
import zstd
from cryptography.hazmat.primitives import hashes, padding
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

from ccl_chromium_reader import ccl_chromium_cache

from .db_decrypt import BackupLayout
from .indexeddb_parser import AttachmentRecord, ChatSummary, IST

HKDF_INFO = {
    "image": b"WhatsApp Image Keys",
    "sticker": b"WhatsApp Image Keys",
    "video": b"WhatsApp Video Keys",
    "audio": b"WhatsApp Audio Keys",
    "ptt": b"WhatsApp Audio Keys",
    "document": b"WhatsApp Document Keys",
}

MIME_EXT_OVERRIDES = {
    "image/jpeg": ".jpg",
    "image/jpg": ".jpg",
    "image/png": ".png",
    "image/webp": ".webp",
    "image/gif": ".gif",
    "video/mp4": ".mp4",
    "video/quicktime": ".mov",
    "application/pdf": ".pdf",
    "application/vnd.openxmlformats-officedocument.wordprocessingml.document": ".docx",
    "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet": ".xlsx",
    "application/vnd.openxmlformats-officedocument.presentationml.presentation": ".pptx",
    "application/zip": ".zip",
    "text/plain": ".txt",
}


def default_dest_dir() -> Path:
    """Return D:\\whatsapp-recovery if D: exists, otherwise Downloads\\whatsapp-recovery."""
    d_drive = Path("D:\\")
    if d_drive.exists():
        return d_drive / "whatsapp-recovery"
    return Path.home() / "Downloads" / "whatsapp-recovery"


def b64_sha256(data: bytes) -> str:
    return base64.b64encode(hashlib.sha256(data).digest()).decode("ascii")


def sanitize_name(name: str, fallback: str = "unnamed") -> str:
    cleaned = re.sub(r'[<>:"/\\|?*\x00-\x1f]', "_", name).strip().rstrip(". ")
    return cleaned or fallback


def guess_extension(mimetype: str | None, mtype: str) -> str:
    if mimetype:
        mt = mimetype.split(";")[0].strip().lower()
        if mt in MIME_EXT_OVERRIDES:
            return MIME_EXT_OVERRIDES[mt]
        ext = mimetypes.guess_extension(mt)
        if ext:
            return ext
    return {"image": ".jpg", "video": ".mp4", "audio": ".ogg", "ptt": ".ogg", "sticker": ".webp"}.get(
        mtype, ".bin"
    )


def decrypt_whatsapp_media(
    enc_bytes: bytes,
    media_key_b64: str,
    mtype: str,
    expected_filehash: str | None,
) -> tuple[bytes, str | None]:
    if mtype not in HKDF_INFO:
        return b"", f"Unsupported media type for HKDF: {mtype}"
    if len(enc_bytes) <= 10:
        return b"", f"Encrypted payload too short ({len(enc_bytes)} bytes)"
    try:
        media_key = base64.b64decode(media_key_b64)
    except Exception as exc:
        return b"", f"Invalid base64 mediaKey: {exc}"

    expanded = HKDF(
        algorithm=hashes.SHA256(),
        length=112,
        salt=b"",
        info=HKDF_INFO[mtype],
    ).derive(media_key)
    iv = expanded[0:16]
    cipher_key = expanded[16:48]
    mac_key = expanded[48:80]

    ciphertext = enc_bytes[:-10]
    mac_tag = enc_bytes[-10:]
    calc_mac = hmac.new(mac_key, iv + ciphertext, hashlib.sha256).digest()[:10]
    if not hmac.compare_digest(calc_mac, mac_tag):
        return b"", "Truncated HMAC-SHA256 verification failed"

    dec = Cipher(algorithms.AES(cipher_key), modes.CBC(iv)).decryptor()
    padded_plain = dec.update(ciphertext) + dec.finalize()

    unpadder = padding.PKCS7(128).unpadder()
    try:
        plain = unpadder.update(padded_plain) + unpadder.finalize()
    except Exception as exc:
        return b"", f"PKCS7 unpadding failed: {exc}"

    actual_hash = b64_sha256(plain)
    if expected_filehash and actual_hash != expected_filehash:
        return b"", f"Plaintext SHA-256 mismatch (got {actual_hash}, expected {expected_filehash})"
    return plain, None


def _decompress_if_encoded(data: bytes, encoding: str) -> bytes:
    enc = encoding.strip().lower()
    try:
        if enc == "gzip":
            return gzip.decompress(data)
        if enc == "br":
            return brotli.decompress(data)
        if enc == "deflate":
            return zlib.decompress(data, -zlib.MAX_WBITS)
        if enc == "zstd":
            return zstd.decompress(data)
    except Exception:
        pass
    return data


def index_local_caches(
    layout: BackupLayout,
    target_filehashes: set[str],
    target_enchashes: set[str],
) -> tuple[dict[str, tuple[bytes, str]], dict[str, tuple[bytes, str]], dict[str, int]]:
    """Scan CacheStorage (without failing on protobuf metadata), HTTP Cache, and LocalState transfers."""
    plain_hits: dict[str, tuple[bytes, str]] = {}
    enc_hits: dict[str, tuple[bytes, str]] = {}
    stats = {"cache_storage_entries": 0, "http_cache_entries": 0, "transfers_files": 0}

    def check_blob(blob: bytes, source_label: str) -> None:
        if not blob:
            return
        h = b64_sha256(blob)
        if h in target_filehashes and h not in plain_hits:
            plain_hits[h] = (blob, source_label)
        if h in target_enchashes and h not in enc_hits:
            enc_hits[h] = (blob, source_label)

    def scan_cache_dir(cdir: Path, source_label: str, stat_key: str) -> None:
        cls = ccl_chromium_cache.guess_cache_class(cdir)
        if cls is None:
            return
        with cls(cdir) as cache:
            for key in cache.keys():
                if "_user_prefs_key_store_" in key:
                    continue
                stats[stat_key] += 1
                try:
                    datas = cache.get_cachefile(key)
                except Exception:
                    continue
                try:
                    metas = cache.get_metadata(key)
                except Exception:
                    metas = [None] * len(datas)
                if len(metas) < len(datas):
                    metas = list(metas) + [None] * (len(datas) - len(metas))
                for meta, data in zip(metas, datas):
                    if data is None:
                        continue
                    check_blob(data, source_label)
                    if meta is not None:
                        ce = (meta.get_attribute("content-encoding") or [""])[0]
                        if ce:
                            dec = _decompress_if_encoded(data, ce)
                            if dec is not data:
                                check_blob(dec, source_label)

    if layout.cache_storage and layout.cache_storage.is_dir():
        for d in layout.cache_storage.rglob("*"):
            if d.is_dir():
                rel = d.relative_to(layout.cache_storage)
                scan_cache_dir(d, f"cache_storage:{rel}", "cache_storage_entries")

    if layout.http_cache and layout.http_cache.is_dir():
        scan_cache_dir(layout.http_cache, "http_cache", "http_cache_entries")

    if layout.session_dir_name:
        transfers_dir = layout.local_state / "sessions" / layout.session_dir_name / "transfers"
        if transfers_dir.is_dir():
            for f in transfers_dir.rglob("*"):
                if f.is_file():
                    stats["transfers_files"] += 1
                    check_blob(f.read_bytes(), "localstate_transfers")

    return plain_hits, enc_hits, stats


def _choose_output_path(
    dest_chat_dir: Path,
    att: AttachmentRecord,
    plaintext: bytes,
    saved_by_hash: dict[str, Path],
    tz: ZoneInfo = IST,
) -> tuple[Path, bool]:
    fhash_b64 = att.filehash_b64 or b64_sha256(plaintext)
    sha_hex = hashlib.sha256(plaintext).hexdigest()
    date_dir = dest_chat_dir / att.date_folder
    date_dir.mkdir(parents=True, exist_ok=True)

    if fhash_b64 in saved_by_hash:
        existing = saved_by_hash[fhash_b64]
        if existing.exists() and hashlib.sha256(existing.read_bytes()).hexdigest() == sha_hex:
            return existing, True

    if isinstance(att.filename, str) and att.filename.strip():
        base_name = sanitize_name(att.filename)
        p = Path(base_name)
        stem, ext = p.stem, p.suffix or guess_extension(att.mimetype, att.type)
    else:
        dt_part = "unknown"
        if att.timestamp is not None:
            dt_ist = datetime.fromtimestamp(att.timestamp, tz=timezone.utc).astimezone(tz)
            dt_part = dt_ist.strftime("%Y%m%d_%H%M%S")
        short_id = sanitize_name(att.message_id.split("_")[-1][:8] or sha_hex[:8], sha_hex[:8])
        prefix = {
            "image": "IMG",
            "video": "VID",
            "document": "DOC",
            "audio": "AUD",
            "ptt": "PTT",
            "sticker": "STK",
        }.get(att.type, "FILE")
        stem = f"{prefix}_{dt_part}_{short_id}"
        ext = guess_extension(att.mimetype, att.type)

    candidate = date_dir / f"{stem}{ext}"
    if candidate.exists():
        if hashlib.sha256(candidate.read_bytes()).hexdigest() == sha_hex:
            saved_by_hash[fhash_b64] = candidate
            return candidate, False
        candidate = date_dir / f"{stem}_{sha_hex[:8]}{ext}"
        idx = 2
        while candidate.exists():
            if hashlib.sha256(candidate.read_bytes()).hexdigest() == sha_hex:
                saved_by_hash[fhash_b64] = candidate
                return candidate, False
            candidate = date_dir / f"{stem}_{sha_hex[:8]}_{idx}{ext}"
            idx += 1

    candidate.write_bytes(plaintext)
    saved_by_hash[fhash_b64] = candidate
    return candidate, False


def recover_chat_attachments(
    chat: ChatSummary,
    attachments: list[AttachmentRecord],
    dest_chat_dir: Path,
    plain_hits: dict[str, tuple[bytes, str]],
    enc_hits: dict[str, tuple[bytes, str]],
    cache_stats: dict[str, int],
    session: requests.Session | None = None,
    log_cb: Callable[[str], None] | None = None,
    tz: ZoneInfo = IST,
) -> dict:
    """Recover all available attachments for one chat and write recovery-manifest.json."""
    dest_chat_dir.mkdir(parents=True, exist_ok=True)
    if session is None:
        session = requests.Session()
        session.headers.update({"User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36"})

    saved_by_hash: dict[str, Path] = {}
    manifest_items = []
    recovered_count = 0
    dedup_count = 0
    failed_count = 0
    source_counts: Counter[str] = Counter()
    failure_counts: Counter[str] = Counter()
    type_counts = Counter(a.type for a in attachments)

    for idx, att in enumerate(attachments, 1):
        urls = []
        if att.deprecated_mms3_url:
            urls.append(att.deprecated_mms3_url)
        if att.direct_path:
            dp_url = "https://mmg.whatsapp.net" + att.direct_path
            if dp_url not in urls:
                urls.append(dp_url)

        server_statuses: list[int | str] = []
        plaintext: bytes | None = None
        recovery_source: str | None = None
        failure_reasons: list[str] = []

        if att.media_key_b64 and urls:
            for url in urls:
                try:
                    resp = session.get(url, timeout=25)
                    server_statuses.append(resp.status_code)
                    if resp.status_code == 200 and resp.content:
                        enc_bytes = resp.content
                        if att.enc_filehash_b64 and b64_sha256(enc_bytes) != att.enc_filehash_b64:
                            failure_reasons.append("server encFilehash mismatch")
                            continue
                        dec, err = decrypt_whatsapp_media(
                            enc_bytes, att.media_key_b64, att.type, att.filehash_b64
                        )
                        if err is None:
                            plaintext = dec
                            recovery_source = "media_server"
                            break
                        failure_reasons.append(f"server decrypt error: {err}")
                    else:
                        failure_reasons.append(f"HTTP {resp.status_code}")
                except Exception as exc:
                    server_statuses.append(f"ERR:{type(exc).__name__}")
                    failure_reasons.append(f"request error: {exc}")

        if plaintext is None and att.filehash_b64 and att.filehash_b64 in plain_hits:
            blob, src_label = plain_hits[att.filehash_b64]
            plaintext = blob
            recovery_source = src_label

        if plaintext is None and att.enc_filehash_b64 and att.enc_filehash_b64 in enc_hits and att.media_key_b64:
            enc_blob, src_label = enc_hits[att.enc_filehash_b64]
            dec, err = decrypt_whatsapp_media(enc_blob, att.media_key_b64, att.type, att.filehash_b64)
            if err is None:
                plaintext = dec
                recovery_source = f"{src_label}(decrypted)"
            else:
                failure_reasons.append(f"cache decrypt error: {err}")

        item: dict = {
            "index": idx,
            "message_id": att.message_id,
            "timestamp_utc": att.timestamp_utc,
            "timestamp_ist": att.timestamp_ist,
            "date_folder": att.date_folder,
            "type": att.type,
            "filename": att.filename,
            "mimetype": att.mimetype,
            "recorded_size": att.size,
            "filehash_b64": att.filehash_b64,
            "encFilehash_b64": att.enc_filehash_b64,
            "directPath": att.direct_path,
            "server_http_statuses": server_statuses,
        }

        if plaintext is not None and recovery_source is not None:
            saved_path, is_dup = _choose_output_path(dest_chat_dir, att, plaintext, saved_by_hash, tz=tz)
            sha_hex = hashlib.sha256(plaintext).hexdigest()
            item["status"] = "recovered_duplicate" if is_dup else "recovered"
            item["recovery_source"] = recovery_source
            item["saved_path"] = str(saved_path)
            item["actual_size"] = len(plaintext)
            item["sha256_hex"] = sha_hex
            item["verified_filehash_b64"] = b64_sha256(plaintext)
            recovered_count += 1
            if is_dup:
                dedup_count += 1
            source_counts[recovery_source] += 1
            if log_cb:
                log_cb(f"[{idx}/{len(attachments)}] RECOVERED ({recovery_source}): {saved_path}")
        else:
            reason = "; ".join(dict.fromkeys(failure_reasons)) if failure_reasons else "no URL or cache match"
            item["status"] = "failed"
            item["failure_reason"] = reason
            failed_count += 1
            failure_counts[str(server_statuses[0]) if server_statuses else reason] += 1
            if log_cb:
                log_cb(f"[{idx}/{len(attachments)}] FAILED ({att.date_folder} {att.type}): {reason}")

        manifest_items.append(item)

    manifest = {
        "target_chat": {"display_name": chat.display_name, "jid": chat.jid},
        "destination": str(dest_chat_dir),
        "timezone": str(tz),
        "generated_at_ist": datetime.now(tz).isoformat(),
        "summary": {
            "total_live_messages": chat.total_messages,
            "total_attachments": len(attachments),
            "attachments_by_type": dict(type_counts),
            "recovered_total": recovered_count,
            "unique_files_saved": recovered_count - dedup_count,
            "deduplicated_references": dedup_count,
            "failed_total": failed_count,
            "recovered_by_source": dict(source_counts),
            "failures_by_reason": dict(failure_counts),
            "cache_scan_stats": cache_stats,
        },
        "attachments": manifest_items,
    }
    manifest_path = dest_chat_dir / "recovery-manifest.json"
    manifest_path.write_text(json.dumps(manifest, indent=2, ensure_ascii=False), encoding="utf-8")
    return manifest
