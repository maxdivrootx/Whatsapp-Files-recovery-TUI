"""Backup and decrypt copies of WhatsApp Desktop WebView2 SQLite/WAL databases."""

from __future__ import annotations

import ctypes
import hashlib
import os
import shutil
import sqlite3
import stat
import struct
import subprocess
from ctypes import wintypes
from dataclasses import dataclass
from pathlib import Path

from cryptography.hazmat.decrepit.ciphers import modes as decrepit_modes
from cryptography.hazmat.primitives import hashes, padding
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC

from .win_keys import (
    WEBVIEW2_STATIC_BYTES,
    WhatsAppPaths,
    get_offline_device_unique_id,
    protect_webview2_secret,
)

PBKDF_ITERATIONS = 10000
PAGE_SIZE = 4096


@dataclass(frozen=True)
class BackupLayout:
    root: Path
    local_state: Path
    indexeddb_leveldb: Path
    indexeddb_blob: Path | None
    cache_storage: Path | None
    http_cache: Path | None
    decrypted_dir: Path
    sqlite_dir: Path
    session_dir_name: str | None = None


NONCRITICAL_LOCK_NAMES = {"LOCK", "LOG", "LOG.old", "applog.txt", "sadRecord.dat"}


def _force_remove_readonly(func, path, _exc_info) -> None:
    try:
        os.chmod(path, stat.S_IWRITE)
        func(path)
    except OSError:
        pass


def _copy_win32_shared(src: Path, dst: Path) -> bool:
    """Try reading a file with FILE_SHARE_READ|WRITE|DELETE via kernel32 CreateFileW."""
    kernel32 = ctypes.WinDLL("kernel32.dll")
    GENERIC_READ = 0x80000000
    FILE_SHARE_ALL = 0x00000001 | 0x00000002 | 0x00000004
    OPEN_EXISTING = 3
    INVALID_HANDLE = ctypes.c_void_p(-1).value

    kernel32.CreateFileW.argtypes = [
        wintypes.LPCWSTR,
        wintypes.DWORD,
        wintypes.DWORD,
        ctypes.c_void_p,
        wintypes.DWORD,
        wintypes.DWORD,
        wintypes.HANDLE,
    ]
    kernel32.CreateFileW.restype = ctypes.c_void_p
    kernel32.ReadFile.argtypes = [
        ctypes.c_void_p,
        ctypes.c_void_p,
        wintypes.DWORD,
        ctypes.POINTER(wintypes.DWORD),
        ctypes.c_void_p,
    ]
    kernel32.ReadFile.restype = wintypes.BOOL
    kernel32.CloseHandle.argtypes = [ctypes.c_void_p]
    kernel32.CloseHandle.restype = wintypes.BOOL

    handle = kernel32.CreateFileW(str(src), GENERIC_READ, FILE_SHARE_ALL, None, OPEN_EXISTING, 0, None)
    if handle == INVALID_HANDLE or not handle:
        return False
    try:
        buf = ctypes.create_string_buffer(65536)
        read_bytes = wintypes.DWORD(0)
        with dst.open("wb") as out:
            while kernel32.ReadFile(handle, buf, 65536, ctypes.byref(read_bytes), None):
                if read_bytes.value == 0:
                    break
                out.write(buf.raw[: read_bytes.value])
        return True
    finally:
        kernel32.CloseHandle(handle)


def _copy_robocopy_file(src: Path, dst: Path) -> bool:
    """Fallback single-file copy via robocopy (tries /B backup mode, then normal)."""
    for extra in (["/B"], []):
        try:
            res = subprocess.run(
                ["robocopy", str(src.parent), str(dst.parent), src.name, "/R:0", "/W:0", "/NFL", "/NDL", "/NJH", "/NJS", *extra],
                capture_output=True,
                timeout=15,
            )
            if res.returncode < 8 and dst.exists():
                return True
        except Exception:
            pass
    return False


def _is_noncritical_locked(rel: Path) -> bool:
    name = rel.name
    parts = {p.lower() for p in rel.parts}
    if name in NONCRITICAL_LOCK_NAMES or name.endswith(".db-shm"):
        return True
    if parts & {"rotatedlogs", "logq", "contactpictures", "cache_data", "cachestorage"}:
        return True
    return False


def _copy_tree(src: Path, dst: Path, ignore_locked: bool = False) -> int:
    """Copy a directory tree safely without touching source files."""
    if dst.exists():
        shutil.rmtree(dst, onerror=_force_remove_readonly)
    dst.mkdir(parents=True, exist_ok=True)
    copied = 0
    for item in src.rglob("*"):
        rel = item.relative_to(src)
        target = dst / rel
        if item.is_dir():
            target.mkdir(parents=True, exist_ok=True)
        elif item.is_file():
            target.parent.mkdir(parents=True, exist_ok=True)
            try:
                shutil.copyfile(item, target)
                copied += 1
            except PermissionError as exc:
                if _copy_win32_shared(item, target) or _copy_robocopy_file(item, target):
                    copied += 1
                elif ignore_locked or _is_noncritical_locked(rel):
                    continue
                else:
                    raise PermissionError(
                        f"Permission denied reading '{item}'. Close WhatsApp Desktop completely "
                        "(check Task Manager for WhatsApp.Root.exe / msedgewebview2.exe) or try "
                        "running Terminal as Administrator, then scan again."
                    ) from exc
    return copied


def create_working_backup(wa_paths: WhatsAppPaths, work_dir: Path) -> BackupLayout:
    """Copy WhatsApp LocalState and WebView2 caches into a working backup folder."""
    backup_root = work_dir / "wa_backup"
    ls_dst = backup_root / "LocalState"
    idb_dst = backup_root / "EBWebView" / "IndexedDB" / wa_paths.indexeddb_leveldb.name
    _copy_tree(wa_paths.local_state, ls_dst)
    _copy_tree(wa_paths.indexeddb_leveldb, idb_dst)

    blob_dst = None
    if wa_paths.indexeddb_blob and wa_paths.indexeddb_blob.is_dir():
        blob_dst = backup_root / "EBWebView" / "IndexedDB" / wa_paths.indexeddb_blob.name
        _copy_tree(wa_paths.indexeddb_blob, blob_dst, ignore_locked=True)

    cs_dst = None
    if wa_paths.cache_storage and wa_paths.cache_storage.is_dir():
        cs_dst = backup_root / "EBWebView" / "CacheStorage"
        _copy_tree(wa_paths.cache_storage, cs_dst, ignore_locked=True)

    cache_dst = None
    if wa_paths.http_cache and wa_paths.http_cache.is_dir():
        cache_dst = backup_root / "EBWebView" / "Cache_Data"
        _copy_tree(wa_paths.http_cache, cache_dst, ignore_locked=True)

    return BackupLayout(
        root=backup_root,
        local_state=ls_dst,
        indexeddb_leveldb=idb_dst,
        indexeddb_blob=blob_dst,
        cache_storage=cs_dst,
        http_cache=cache_dst,
        decrypted_dir=work_dir / "wa_decrypted",
        sqlite_dir=work_dir / "wa_sqlite",
    )


def layout_from_existing_backup(backup_root: Path, work_dir: Path) -> BackupLayout:
    """Construct a BackupLayout from a pre-existing backup directory."""
    ls = backup_root / "LocalState"
    eb = backup_root / "EBWebView"
    idb = eb / "IndexedDB" / "https_web.whatsapp.com_0.indexeddb.leveldb"
    blob = eb / "IndexedDB" / "https_web.whatsapp.com_0.indexeddb.blob"
    cs = eb / "Service Worker" / "CacheStorage"
    if not cs.is_dir():
        cs = eb / "CacheStorage"
    hc = eb / "Cache" / "Cache_Data"
    if not hc.is_dir():
        hc = eb / "Cache_Data"
    if not ls.is_dir() or not idb.is_dir():
        raise FileNotFoundError(f"Expected LocalState and IndexedDB inside backup root: {backup_root}")
    return BackupLayout(
        root=backup_root,
        local_state=ls,
        indexeddb_leveldb=idb,
        indexeddb_blob=blob if blob.is_dir() else None,
        cache_storage=cs if cs.is_dir() else None,
        http_cache=hc if hc.is_dir() else None,
        decrypted_dir=work_dir / "wa_decrypted",
        sqlite_dir=work_dir / "wa_sqlite",
    )


def _decrypt_page(key: bytes, page_number: int, page_data: bytes) -> bytes:
    iv = struct.pack("<i", page_number) + page_data[-12:]
    cipher = Cipher(algorithms.AES(key), decrepit_modes.OFB(iv))
    enc = cipher.encryptor()
    return enc.update(page_data) + enc.finalize()


def _decrypt_db_file(key: bytes, src: Path, dst: Path) -> None:
    data = src.read_bytes()
    if len(data) == 0 or len(data) % PAGE_SIZE != 0:
        raise ValueError(f"Invalid encrypted DB size ({len(data)} bytes) for {src}")
    out = bytearray()
    for offset in range(0, len(data), PAGE_SIZE):
        page_num = offset // PAGE_SIZE + 1
        page = data[offset : offset + PAGE_SIZE]
        dec = bytearray(_decrypt_page(key, page_num, page))
        if page_num == 1:
            dec[0x10:0x18] = page[0x10:0x18]
        out.extend(dec)
    dst.write_bytes(bytes(out))


def _wal_checksum_update(data: bytes, s0: int, s1: int, big_endian: bool) -> tuple[int, int]:
    fmt = ">II" if big_endian else "<II"
    for i in range(0, len(data), 8):
        x0, x1 = struct.unpack_from(fmt, data, i)
        s0 = (s0 + x0 + s1) & 0xFFFFFFFF
        s1 = (s1 + x1 + s0) & 0xFFFFFFFF
    return s0, s1


def _decrypt_wal_file(key: bytes, src: Path, dst: Path) -> int:
    data = src.read_bytes()
    if len(data) < 32:
        dst.write_bytes(data)
        return 0
    header = data[:32]
    magic = struct.unpack_from(">I", header, 0)[0]
    if magic == 0x377F0683:
        big_endian = True
    elif magic == 0x377F0682:
        big_endian = False
    else:
        raise ValueError(f"Unexpected WAL magic 0x{magic:08x} in {src}")

    wal_page_size = struct.unpack_from(">I", header, 8)[0]
    if wal_page_size != PAGE_SIZE:
        raise ValueError(f"Unexpected WAL page size {wal_page_size} in {src}")

    run_s0, run_s1 = struct.unpack_from(">II", header, 24)
    out = bytearray(header)
    frame_size = 24 + PAGE_SIZE
    frames = 0

    for offset in range(32, len(data) - frame_size + 1, frame_size):
        frame_hdr = bytearray(data[offset : offset + 24])
        page_data = data[offset + 24 : offset + frame_size]
        page_index = struct.unpack_from(">i", frame_hdr, 0)[0]
        dec = bytearray(_decrypt_page(key, page_index, page_data))
        if page_index == 1:
            dec[0x10:0x18] = page_data[0x10:0x18]

        run_s0, run_s1 = _wal_checksum_update(bytes(frame_hdr[:8]), run_s0, run_s1, big_endian)
        run_s0, run_s1 = _wal_checksum_update(bytes(dec), run_s0, run_s1, big_endian)
        struct.pack_into(">II", frame_hdr, 16, run_s0, run_s1)

        out.extend(frame_hdr)
        out.extend(dec)
        frames += 1

    dst.write_bytes(bytes(out))
    return frames


def _carve_wal_client_keys(wal_path: Path) -> list[bytes]:
    data = wal_path.read_bytes()
    if len(data) < 32:
        return []
    page_size = struct.unpack_from(">I", data, 8)[0]
    results = []
    offset = 32
    while offset + 24 + page_size <= len(data):
        p_start = offset + 24
        p_end = p_start + page_size
        cursor = p_start
        while cursor < p_end - 15:
            rec_hdr_size = data[cursor]
            if 5 <= rec_hdr_size <= 9:
                t_acc, t_ck, _t_salt, t_ts = data[cursor + 1 : cursor + 5]
                if t_ck >= 12 and (t_ck % 2 == 0) and (1 <= t_ts <= 6) and (t_acc == 0 or t_acc <= 6):
                    blob_size = (t_ck - 12) // 2
                    if 16 <= blob_size <= 64:
                        col1_size = {1: 1, 2: 2, 3: 3, 4: 4, 5: 6, 6: 8}.get(t_acc, 0)
                        d_start = cursor + rec_hdr_size + col1_size
                        if d_start + blob_size <= p_end:
                            results.append(data[d_start : d_start + blob_size])
                            cursor += rec_hdr_size + col1_size + blob_size - 1
            cursor += 1
        offset += 24 + page_size
    return results


def _carve_wal_native_settings(wal_path: Path) -> dict[int, bytes]:
    data = wal_path.read_bytes()
    if len(data) < 32:
        return {}
    page_size = struct.unpack_from(">I", data, 8)[0]
    found: dict[int, bytes] = {}
    offset = 32
    while offset + 24 + page_size <= len(data):
        p_start = offset + 24
        p_end = p_start + page_size
        cursor = p_start
        while cursor < p_end - 10:
            rec_hdr_size = data[cursor]
            if rec_hdr_size == 3:
                t_key = data[cursor + 1]
                t_val = data[cursor + 2]
                valid_key = (1 <= t_key <= 6) or (t_key in (8, 9))
                valid_val = (t_val == 0) or (t_val >= 12 and t_val % 2 == 0)
                if valid_key and valid_val:
                    key_len = 0
                    key_val = None
                    if t_key == 8:
                        key_val = 0
                    elif t_key == 9:
                        key_val = 1
                    else:
                        key_len = {1: 1, 2: 2, 3: 3, 4: 4, 5: 6, 6: 8}[t_key]
                        k_start = cursor + rec_hdr_size
                        if k_start + key_len <= p_end:
                            if key_len == 1:
                                key_val = struct.unpack_from(">b", data, k_start)[0]
                            elif key_len == 2:
                                key_val = struct.unpack_from(">h", data, k_start)[0]
                            elif key_len == 4:
                                key_val = struct.unpack_from(">i", data, k_start)[0]
                    if t_val >= 12 and isinstance(key_val, int):
                        blob_size = (t_val - 12) // 2
                        v_start = cursor + rec_hdr_size + key_len
                        if v_start + blob_size <= p_end and blob_size > 0:
                            found[key_val] = data[v_start : v_start + blob_size]
                            cursor += rec_hdr_size + key_len + blob_size - 1
            cursor += 1
        offset += 24 + page_size
    return found


def _pbkdf2_sha256(password: bytes, salt: bytes, length: int) -> bytes:
    kdf = PBKDF2HMAC(
        algorithm=hashes.SHA256(),
        length=length,
        salt=salt,
        iterations=PBKDF_ITERATIONS,
    )
    return kdf.derive(password)


def _derive_native_settings_key(client_key: bytes, oduid: bytes) -> bytes:
    aux_key = _pbkdf2_sha256(client_key, oduid, 32)
    iv = _pbkdf2_sha256(aux_key, oduid, 16)
    padder = padding.PKCS7(128).padder()
    padded = padder.update(WEBVIEW2_STATIC_BYTES) + padder.finalize()
    cipher = Cipher(algorithms.AES(aux_key), modes.CBC(iv))
    enc = cipher.encryptor()
    return enc.update(padded) + enc.finalize()


def _validate_sqlite(db_path: Path, wal_path: Path | None, work_dir: Path) -> tuple[Path, str]:
    work_dir.mkdir(parents=True, exist_ok=True)
    w_db = work_dir / db_path.name
    shutil.copy2(db_path, w_db)
    if wal_path and wal_path.exists():
        shutil.copy2(wal_path, work_dir / wal_path.name)
    conn = sqlite3.connect(str(w_db))
    try:
        integrity = conn.execute("PRAGMA integrity_check;").fetchone()[0]
        if integrity != "ok":
            raise RuntimeError(f"SQLite integrity check failed for {db_path.name}: {integrity}")
        return w_db, integrity
    finally:
        conn.close()


def decrypt_backed_up_databases(layout: BackupLayout) -> tuple[BackupLayout, dict[str, str]]:
    """Decrypt backed-up WhatsApp native SQLite databases using live Windows user/device context."""
    _, oduid = get_offline_device_unique_id()
    session_secret = protect_webview2_secret()

    for d in (layout.decrypted_dir, layout.sqlite_dir):
        if d.exists():
            shutil.rmtree(d)
        d.mkdir(parents=True, exist_ok=True)

    status: dict[str, str] = {}

    sess_db_out = layout.decrypted_dir / "session.db"
    sess_wal_out = layout.decrypted_dir / "session.db-wal"
    _decrypt_db_file(session_secret, layout.local_state / "session.db", sess_db_out)
    if (layout.local_state / "session.db-wal").exists():
        _decrypt_wal_file(session_secret, layout.local_state / "session.db-wal", sess_wal_out)
    sess_sql, integrity = _validate_sqlite(
        sess_db_out, sess_wal_out if sess_wal_out.exists() else None, layout.sqlite_dir
    )
    status["session.db"] = integrity

    client_keys = _carve_wal_client_keys(sess_wal_out) if sess_wal_out.exists() else []
    conn = sqlite3.connect(str(sess_sql))
    try:
        for (ck,) in conn.execute("SELECT clientKey FROM session_accounts;").fetchall():
            if isinstance(ck, (bytes, bytearray)) and len(ck) > 0:
                client_keys.append(bytes(ck))
    finally:
        conn.close()

    if not client_keys:
        raise RuntimeError("No clientKey found in session.db or session.db-wal.")
    client_key = client_keys[-1]
    session_dir_name = hashlib.sha1(client_key).hexdigest().upper()

    src_sess = layout.local_state / "sessions" / session_dir_name
    if not src_sess.is_dir():
        raise FileNotFoundError(f"Session directory not found: {src_sess}")

    dec_sess = layout.decrypted_dir / "sessions" / session_dir_name
    sql_sess = layout.sqlite_dir / "sessions" / session_dir_name
    dec_sess.mkdir(parents=True, exist_ok=True)
    sql_sess.mkdir(parents=True, exist_ok=True)

    ns_key = _derive_native_settings_key(client_key, oduid)
    ns_db_out = dec_sess / "nativeSettings.db"
    ns_wal_out = dec_sess / "nativeSettings.db-wal"
    _decrypt_db_file(ns_key, src_sess / "nativeSettings.db", ns_db_out)
    if (src_sess / "nativeSettings.db-wal").exists():
        _decrypt_wal_file(ns_key, src_sess / "nativeSettings.db-wal", ns_wal_out)
    ns_sql, integrity = _validate_sqlite(
        ns_db_out, ns_wal_out if ns_wal_out.exists() else None, sql_sess
    )
    status["nativeSettings.db"] = integrity

    ns_keys = _carve_wal_native_settings(ns_wal_out) if ns_wal_out.exists() else {}
    conn = sqlite3.connect(str(ns_sql))
    try:
        for k, v in conn.execute("SELECT key, value FROM settings;").fetchall():
            if isinstance(k, int) and isinstance(v, (bytes, bytearray)) and len(v) > 0:
                ns_keys[k] = bytes(v)
    finally:
        conn.close()

    key_map = {
        1: ["genericStorage"],
        2: ["abprops", "contacts", "contactsState", "mediaDownloads", "metaconfig"],
    }
    for ktype, names in key_map.items():
        if ktype not in ns_keys:
            continue
        kbytes = ns_keys[ktype]
        for name in names:
            src_db = src_sess / f"{name}.db"
            src_wal = src_sess / f"{name}.db-wal"
            if not src_db.exists():
                continue
            dst_db = dec_sess / f"{name}.db"
            dst_wal = dec_sess / f"{name}.db-wal"
            _decrypt_db_file(kbytes, src_db, dst_db)
            if src_wal.exists():
                _decrypt_wal_file(kbytes, src_wal, dst_wal)
            _, db_integrity = _validate_sqlite(
                dst_db, dst_wal if dst_wal.exists() else None, sql_sess
            )
            status[f"{name}.db"] = db_integrity

    updated_layout = BackupLayout(
        root=layout.root,
        local_state=layout.local_state,
        indexeddb_leveldb=layout.indexeddb_leveldb,
        indexeddb_blob=layout.indexeddb_blob,
        cache_storage=layout.cache_storage,
        http_cache=layout.http_cache,
        decrypted_dir=layout.decrypted_dir,
        sqlite_dir=layout.sqlite_dir,
        session_dir_name=session_dir_name,
    )
    return updated_layout, status
