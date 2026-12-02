# WhatsApp Desktop Media Recovery (Standalone App)

Standalone Python desktop app (Tkinter GUI + CLI) to recover verified images, documents, and videos from an existing Windows WhatsApp Desktop (WebView2) session **without PowerShell** and **without modifying or closing the live session**.

## How It Works
- Calls `clipc.dll::GetOfflineDeviceUniqueID` and `ncrypt.dll` DPAPI-NG (`LOCAL=user`) directly from Python via `ctypes` (no PowerShell, no admin elevation required in normal user context).
- Copies `LocalState`, `IndexedDB`, `Service Worker\CacheStorage`, and `Cache\Cache_Data` to a temporary working directory.
- Decrypts copied SQLite + WAL databases (restoring page-1 plaintext bytes and recomputing WAL frame checksums) and validates them with `PRAGMA integrity_check`.
- Parses `model-storage/chat`, `group-metadata`, `contact`, and `message` via `ccl_chromium_reader`, retaining the latest live record per key.
- Downloads available encrypted attachments (HKDF-SHA256 + 10-byte HMAC-SHA256 + AES-256-CBC + SHA-256 verification) and scans `CacheStorage` (decoupled from protobuf metadata), `Cache_Data`, and `LocalState\...\transfers`.
- Saves verified originals into `<destination>\<chat-name>\DD-MM-YYYY` (`Asia/Kolkata`) and writes `recovery-manifest.json` without exposing `mediaKey` or session secrets.

## One-Command TUI Launcher

From **any** terminal (PowerShell or CMD), run:

```powershell
wa-tui
```

*(A launcher shim is installed at `C:\Users\User\.local\bin\wa-tui.cmd`, and `wa-tui.cmd` is also in the project root.)*

TUI keyboard shortcuts:
- `s`: Scan chats (copies & decrypts DBs, parses IndexedDB)
- `Space` / `Enter`: Toggle chat selection (`[x]` / `[ ]`)
- `t`: Select Top N chats
- `c`: Clear selection
- `r`: Recover selected chats
- `q`: Quit

## Running From Source

Launch GUI:
```powershell
.venv\Scripts\python.exe -m wa_recovery
```

Launch TUI:
```powershell
.venv\Scripts\wa-tui.exe
```

### CLI Examples

List the top 20 recent chats with attachments:
```powershell
.venv\Scripts\python.exe -m wa_recovery --list-chats --only-with-media --limit 20
```

Recover the top 2 most recent chats with attachments:
```powershell
.venv\Scripts\python.exe -m wa_recovery --top 2 --only-with-media --dest D:\whatsapp-recovery
```

Recover a specific chat by name:
```powershell
.venv\Scripts\python.exe -m wa_recovery --chat "barber bhaiya" --dest D:\whatsapp-recovery
```

## Building a Standalone `.exe` (Optional)

```powershell
uv pip install --python .venv\Scripts\python.exe pyinstaller
.venv\Scripts\pyinstaller.exe --noconfirm --onefile --windowed --name WhatsAppMediaRecovery --paths src src\wa_recovery\gui.py
```
