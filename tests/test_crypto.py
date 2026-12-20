"""Phase 7 acceptance: round-trip encrypt/decrypt, wrong passphrase fails."""

import io
import zipfile

import pytest

from cda.util.crypto import (
    DecryptError,
    decrypt,
    encrypt,
    pack_folder,
    unpack_folder,
)

PASS = "correct horse battery"


def test_round_trip():
    data = b'{"event": "plan"}\n' * 100
    assert decrypt(encrypt(data, PASS), PASS) == data


def test_round_trip_empty_and_unicode_passphrase():
    assert decrypt(encrypt(b"", "pässwörd ✓ 日本"), "pässwörd ✓ 日本") == b""


def test_wrong_passphrase_fails():
    blob = encrypt(b"secret findings", PASS)
    with pytest.raises(DecryptError, match="passphrase"):
        decrypt(blob, "wrong horse battery")


def test_any_changed_byte_fails():
    blob = bytearray(encrypt(b"secret findings", PASS))
    for position in (4, 25, len(blob) - 1):  # salt, nonce, ciphertext/tag
        tampered = bytearray(blob)
        tampered[position] ^= 0x01
        with pytest.raises(DecryptError):
            decrypt(bytes(tampered), PASS)


@pytest.mark.parametrize("blob", [b"", b"CDA1", b"NOPE" + bytes(60)])
def test_not_a_cda_file(blob):
    with pytest.raises(DecryptError):
        decrypt(blob, PASS)


def test_same_data_encrypts_differently_each_time():
    assert encrypt(b"x", PASS) != encrypt(b"x", PASS)  # random salt and nonce


def test_plaintext_not_visible_in_ciphertext():
    assert b"192.168.1.14" not in encrypt(b"host 192.168.1.14 has RDP open", PASS)


@pytest.mark.parametrize("bad", ["", "short", 12345678])
def test_weak_or_invalid_passphrase_refused(bad):
    with pytest.raises(ValueError):
        encrypt(b"x", bad)


# --- folder packing --------------------------------------------------------------------


def test_pack_and_unpack_folder(tmp_path):
    src = tmp_path / "work"
    (src / "reports" / "r1").mkdir(parents=True)
    (src / "audit.jsonl").write_text("line\n", encoding="utf-8")
    (src / "reports" / "r1" / "report.md").write_text("# Report\n", encoding="utf-8")
    out = tmp_path / "out"
    unpack_folder(pack_folder(src), out)
    assert (out / "audit.jsonl").read_text(encoding="utf-8") == "line\n"
    assert (out / "reports" / "r1" / "report.md").read_text(encoding="utf-8") == "# Report\n"


@pytest.mark.parametrize(
    "name", ["../evil.txt", "/abs/evil.txt", "C:/evil.txt", "a/../../evil.txt"]
)
def test_unpack_refuses_paths_outside_the_folder(tmp_path, name):
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as z:
        z.writestr(name, "x")
    with pytest.raises(DecryptError, match="unsafe"):
        unpack_folder(buf.getvalue(), tmp_path / "out")
    assert not (tmp_path / "evil.txt").exists()


def test_unpack_refuses_non_empty_folder(tmp_path):
    out = tmp_path / "out"
    out.mkdir()
    (out / "keep.txt").write_text("mine", encoding="utf-8")
    with pytest.raises(FileExistsError):
        unpack_folder(pack_folder(tmp_path / "out"), out)
