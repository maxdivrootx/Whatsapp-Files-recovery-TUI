"""Windows native key extraction and WhatsApp Desktop path discovery (no PowerShell)."""

from __future__ import annotations

import ctypes
import os
from ctypes import wintypes
from dataclasses import dataclass
from pathlib import Path

WEBVIEW2_STATIC_BYTES = bytes.fromhex("23a7f19c11e5bd784235c96f85d24913")
ODUID_SALT = "cv1g1gv".encode("utf-16-le")


@dataclass(frozen=True)
class WhatsAppPaths:
    package_dir: Path
    local_state: Path
    webview_default: Path
    indexeddb_leveldb: Path
    indexeddb_blob: Path | None
    cache_storage: Path | None
    http_cache: Path | None


def discover_whatsapp_paths() -> WhatsAppPaths:
    """Locate the installed Windows WhatsApp Desktop WebView2 data directories."""
    local_appdata = os.environ.get("LOCALAPPDATA")
    if not local_appdata:
        raise FileNotFoundError("LOCALAPPDATA environment variable is not set.")
    packages_dir = Path(local_appdata) / "Packages"
    candidates = sorted(packages_dir.glob("5319275A.WhatsAppDesktop_*"))
    for pkg in candidates:
        local_state = pkg / "LocalState"
        webview_default = pkg / "LocalCache" / "EBWebView" / "Default"
        idb_dir = webview_default / "IndexedDB" / "https_web.whatsapp.com_0.indexeddb.leveldb"
        if local_state.is_dir() and idb_dir.is_dir():
            blob_dir = webview_default / "IndexedDB" / "https_web.whatsapp.com_0.indexeddb.blob"
            cs_dir = webview_default / "Service Worker" / "CacheStorage"
            http_cache_dir = webview_default / "Cache" / "Cache_Data"
            return WhatsAppPaths(
                package_dir=pkg,
                local_state=local_state,
                webview_default=webview_default,
                indexeddb_leveldb=idb_dir,
                indexeddb_blob=blob_dir if blob_dir.is_dir() else None,
                cache_storage=cs_dir if cs_dir.is_dir() else None,
                http_cache=http_cache_dir if http_cache_dir.is_dir() else None,
            )
    raise FileNotFoundError(
        "WhatsApp Desktop WebView2 installation not found under LOCALAPPDATA\\Packages\\5319275A.WhatsAppDesktop_*"
    )


def get_offline_device_unique_id(salt: bytes = ODUID_SALT) -> tuple[int, bytes]:
    """Call clipc.dll::GetOfflineDeviceUniqueID in the current Windows device context."""
    clipc = ctypes.WinDLL("clipc.dll")
    fn = clipc.GetOfflineDeviceUniqueID
    fn.argtypes = [
        wintypes.UINT,
        ctypes.c_void_p,
        ctypes.POINTER(wintypes.UINT),
        ctypes.POINTER(wintypes.UINT),
        ctypes.c_void_p,
        wintypes.UINT,
        wintypes.UINT,
    ]
    fn.restype = ctypes.c_int32

    salt_buf = (ctypes.c_ubyte * len(salt)).from_buffer_copy(salt)
    method = wintypes.UINT(0)
    cb_system_id = wintypes.UINT(32)
    out_buf = (ctypes.c_ubyte * 32)()

    hr = fn(
        len(salt),
        ctypes.byref(salt_buf),
        ctypes.byref(method),
        ctypes.byref(cb_system_id),
        ctypes.byref(out_buf),
        0,
        0,
    )
    if hr < 0:
        raise OSError(f"GetOfflineDeviceUniqueID failed with HRESULT 0x{hr & 0xFFFFFFFF:08X}")
    return int(method.value), bytes(out_buf[: cb_system_id.value])


def protect_webview2_secret(
    secret_bytes: bytes = WEBVIEW2_STATIC_BYTES,
    descriptor: str = "LOCAL=user",
) -> bytes:
    """Call ncrypt.dll DPAPI-NG NCryptProtectSecret and return the 32-byte session DB key."""
    ncrypt = ctypes.WinDLL("ncrypt.dll")
    kernel32 = ctypes.WinDLL("kernel32.dll")

    ncrypt.NCryptCreateProtectionDescriptor.argtypes = [
        wintypes.LPCWSTR,
        wintypes.DWORD,
        ctypes.POINTER(ctypes.c_void_p),
    ]
    ncrypt.NCryptCreateProtectionDescriptor.restype = ctypes.c_int32

    ncrypt.NCryptProtectSecret.argtypes = [
        ctypes.c_void_p,
        wintypes.DWORD,
        ctypes.c_void_p,
        wintypes.ULONG,
        ctypes.c_void_p,
        wintypes.HWND,
        ctypes.POINTER(ctypes.c_void_p),
        ctypes.POINTER(wintypes.ULONG),
    ]
    ncrypt.NCryptProtectSecret.restype = ctypes.c_int32

    ncrypt.NCryptCloseProtectionDescriptor.argtypes = [ctypes.c_void_p]
    ncrypt.NCryptCloseProtectionDescriptor.restype = ctypes.c_int32

    kernel32.LocalFree.argtypes = [ctypes.c_void_p]
    kernel32.LocalFree.restype = ctypes.c_void_p

    h_desc = ctypes.c_void_p()
    status = ncrypt.NCryptCreateProtectionDescriptor(descriptor, 0, ctypes.byref(h_desc))
    if status != 0:
        raise OSError(f"NCryptCreateProtectionDescriptor failed with status 0x{status & 0xFFFFFFFF:08X}")

    ptr_out = ctypes.c_void_p()
    size_out = wintypes.ULONG(0)
    try:
        in_buf = (ctypes.c_ubyte * len(secret_bytes)).from_buffer_copy(secret_bytes)
        status = ncrypt.NCryptProtectSecret(
            h_desc,
            0,
            ctypes.byref(in_buf),
            len(secret_bytes),
            None,
            None,
            ctypes.byref(ptr_out),
            ctypes.byref(size_out),
        )
        if status != 0:
            raise OSError(f"NCryptProtectSecret failed with status 0x{status & 0xFFFFFFFF:08X}")
        if size_out.value < 32:
            raise RuntimeError(f"Unexpected DPAPI-NG blob size: {size_out.value}")
        protected = ctypes.string_at(ptr_out.value, size_out.value)
        return protected[:32]
    finally:
        if ptr_out.value:
            kernel32.LocalFree(ptr_out)
        if h_desc.value:
            ncrypt.NCryptCloseProtectionDescriptor(h_desc)
