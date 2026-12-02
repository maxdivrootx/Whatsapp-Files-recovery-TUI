import hashlib
import hmac
import os
import tempfile
import unittest
from pathlib import Path

from cryptography.hazmat.primitives import hashes, padding
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

from wa_recovery.media_recovery import b64_sha256, decrypt_whatsapp_media, sanitize_name
from wa_recovery.win_keys import (
    discover_whatsapp_paths,
    get_offline_device_unique_id,
    protect_webview2_secret,
)


class RecoveryTests(unittest.TestCase):
    def test_win_keys_ctypes(self) -> None:
        method, oduid = get_offline_device_unique_id()
        self.assertEqual(len(oduid), 32)
        self.assertGreaterEqual(method, 0)
        secret = protect_webview2_secret()
        self.assertEqual(len(secret), 32)

    def test_discover_whatsapp_paths(self) -> None:
        wa = discover_whatsapp_paths()
        self.assertTrue(wa.local_state.is_dir())
        self.assertTrue(wa.indexeddb_leveldb.is_dir())

    def test_whatsapp_media_decrypt_roundtrip(self) -> None:
        import base64

        media_key = os.urandom(32)
        media_key_b64 = base64.b64encode(media_key).decode("ascii")
        plaintext = b"hello whatsapp recovery test payload!" * 17
        expected_hash = b64_sha256(plaintext)

        expanded = HKDF(
            algorithm=hashes.SHA256(),
            length=112,
            salt=b"",
            info=b"WhatsApp Document Keys",
        ).derive(media_key)
        iv, ckey, mkey = expanded[0:16], expanded[16:48], expanded[48:80]

        padder = padding.PKCS7(128).padder()
        padded = padder.update(plaintext) + padder.finalize()
        enc = Cipher(algorithms.AES(ckey), modes.CBC(iv)).encryptor()
        ciphertext = enc.update(padded) + enc.finalize()
        mac = hmac.new(mkey, iv + ciphertext, hashlib.sha256).digest()[:10]

        dec, err = decrypt_whatsapp_media(ciphertext + mac, media_key_b64, "document", expected_hash)
        self.assertIsNone(err)
        self.assertEqual(dec, plaintext)

        _, bad_err = decrypt_whatsapp_media(ciphertext + b"\x00" * 10, media_key_b64, "document", expected_hash)
        self.assertIsNotNone(bad_err)

    def test_sanitize_name(self) -> None:
        self.assertEqual(sanitize_name('a<b>c:d/e\\f|g?h*i.'), "a_b_c_d_e_f_g_h_i")

    def test_copy_tree_skips_noncritical_locked_files(self) -> None:
        from unittest.mock import patch
        from wa_recovery.db_decrypt import _copy_tree

        with tempfile.TemporaryDirectory() as td:
            src = Path(td) / "src"
            dst = Path(td) / "dst"
            src.mkdir()
            (src / "LOCK").write_bytes(b"")
            (src / "0001.ldb").write_bytes(b"data")

            orig_copyfile = __import__("shutil").copyfile

            def fake_copyfile(s, d):
                if Path(s).name == "LOCK":
                    raise PermissionError("locked")
                return orig_copyfile(s, d)

            with patch("wa_recovery.db_decrypt.shutil.copyfile", side_effect=fake_copyfile), patch(
                "wa_recovery.db_decrypt._copy_win32_shared", return_value=False
            ), patch("wa_recovery.db_decrypt._copy_robocopy_file", return_value=False):
                count = _copy_tree(src, dst)
            self.assertEqual(count, 1)
            self.assertTrue((dst / "0001.ldb").exists())

    def test_recover_chat_attachments_from_cache(self) -> None:
        from wa_recovery.indexeddb_parser import AttachmentRecord, ChatSummary
        from wa_recovery.media_recovery import recover_chat_attachments

        payload = b"\xff\xd8\xff\xe0test-jpeg-bytes"
        fhash = b64_sha256(payload)
        chat = ChatSummary(
            jid="12345@lid",
            display_name="Test Chat",
            kind="direct",
            last_activity_ts=1795598455.0,
            last_activity_ist="25-11-2026 14:50",
            pinned=False,
            archived=False,
            total_messages=1,
            attachment_count=1,
            counts_by_type={"image": 1},
        )
        att = AttachmentRecord(
            chat_jid="12345@lid",
            chat_name="Test Chat",
            message_id="false_12345@lid_ABC123",
            timestamp=1795598455.0,
            timestamp_utc="2026-11-25T09:20:55+00:00",
            timestamp_ist="2026-11-25T14:50:55+05:30",
            date_folder="25-11-2026",
            type="image",
            filename=None,
            mimetype="image/jpeg",
            size=len(payload),
            media_key_b64=None,
            filehash_b64=fhash,
            enc_filehash_b64=None,
            direct_path=None,
            deprecated_mms3_url=None,
        )
        with tempfile.TemporaryDirectory() as td:
            dest_chat = Path(td) / "Test Chat"
            manifest = recover_chat_attachments(
                chat=chat,
                attachments=[att],
                dest_chat_dir=dest_chat,
                plain_hits={fhash: (payload, "cache_storage:test")},
                enc_hits={},
                cache_stats={"cache_storage_entries": 1, "http_cache_entries": 0, "transfers_files": 0},
            )
            self.assertEqual(manifest["summary"]["recovered_total"], 1)
            saved = Path(manifest["attachments"][0]["saved_path"])
            self.assertTrue(saved.exists())
            self.assertEqual(saved.read_bytes(), payload)

    def test_tui_headless_smoke(self) -> None:
        import asyncio
        from wa_recovery.tui import WhatsAppRecoveryTUI

        async def _run() -> None:
            app = WhatsAppRecoveryTUI()
            async with app.run_test() as pilot:
                await pilot.pause()
                self.assertEqual(app.title, "WhatsApp Desktop Media Recovery")
                await pilot.press("q")

        asyncio.run(_run())


if __name__ == "__main__":
    unittest.main()
