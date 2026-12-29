# SPDX-License-Identifier: Apache-2.0
"""Unit and adversarial tests for streaming stdout/artifact DLP redaction (Gap 28, #1305)."""

from __future__ import annotations

import io
import os
import stat
from collections.abc import Sequence
from pathlib import Path

import pytest

from safo import stdout_dlp
from safo.errors import ConfigError

# Synthetic test fixtures (all fake values constructed at test time).
FAKE_GHP = "ghp_" + "A1b2C3d4E5f6G7h8I9j0K1l2M3n4O5p6Q7r8"
FAKE_AWS = "AKIA" + "IOSFODNN7EXAMPLE"
FAKE_JWT = "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c"
FAKE_DOPPLER = "dp.st." + "AbCdEfGhIjKlMnOpQrStUvWxYz012345"
FAKE_SK = "sk-" + "projTestKey1234567890AbCdEf"
FAKE_URL_CRED = "https://deploy_user:SuperSecretP4ss99@db.example.com/app"
FAKE_ASSIGN = "api_key=Zx9Qp2Lm7Vn4Kr8Ts3Wd1Yf6"


def _stream_in_chunks(
    text: str,
    chunk_size: int,
    *,
    deny_terms: Sequence[str] = (),
    overlap_chars: int = stdout_dlp.DEFAULT_OVERLAP_CHARS,
) -> tuple[str, stdout_dlp.RedactionSummary]:
    redactor = stdout_dlp.StreamRedactor(deny_terms=deny_terms, overlap_chars=overlap_chars)
    pieces: list[str] = []
    for i in range(0, len(text), chunk_size):
        pieces.append(redactor.feed(text[i : i + chunk_size]))
    pieces.append(redactor.flush())
    return "".join(pieces), redactor.summary()


@pytest.mark.parametrize("chunk_size", [1, 3, 7, 13, 37, 128, 1024])
def test_split_boundary_secrets_are_caught_at_every_chunk_size(chunk_size: int) -> None:
    prefix = "worker log " + ("x" * 190) + " "
    body = (
        f"{prefix}token={FAKE_GHP} aws={FAKE_AWS} jwt={FAKE_JWT} "
        f"doppler={FAKE_DOPPLER} openai={FAKE_SK} url={FAKE_URL_CRED} {FAKE_ASSIGN} tail\n"
    )
    redacted, summary = _stream_in_chunks(body, chunk_size, overlap_chars=128)
    secrets_to_hide = (
        FAKE_GHP,
        FAKE_AWS,
        FAKE_JWT,
        FAKE_DOPPLER,
        FAKE_SK,
        "SuperSecretP4ss99",
        "Zx9Qp2Lm7Vn4Kr8Ts3Wd1Yf6",
    )
    for secret in secrets_to_hide:
        assert secret not in redacted
        # Never leak raw secret into summary dict either
        assert secret not in str(summary.to_dict())
    assert "[REDACTED:secret]" in redacted
    assert "[REDACTED:jwt]" in redacted
    assert "[REDACTED:url-credential]" in redacted
    assert "[REDACTED:assignment]" in redacted
    assert summary.redacted and summary.total >= 7


def test_multiline_pem_private_key_split_across_chunks_with_bounded_memory() -> None:
    # Build a large synthetic PEM block (~40 KiB) split across tiny chunks.
    header = "-----BEGIN RSA PRIVATE KEY-----\n"
    key_body = ("MIIEowIBAAKCAQEA7FakeKeyDataLine0123456789abcdef\n") * 800
    footer = "-----END RSA PRIVATE KEY-----\n"
    stream_text = "before\n" + header + key_body + footer + "after-safe-line\n"

    redactor = stdout_dlp.StreamRedactor(overlap_chars=128)
    out_parts: list[str] = []
    max_buf = 0
    for i in range(0, len(stream_text), 19):
        out_parts.append(redactor.feed(stream_text[i : i + 19]))
        max_buf = max(max_buf, len(redactor._buf))
    out_parts.append(redactor.flush())
    result = "".join(out_parts)

    assert "MIIEowIBAAKCAQEA7" not in result
    assert "BEGIN RSA PRIVATE KEY" not in result
    assert "END RSA PRIVATE KEY" not in result
    assert result == "before\n[REDACTED:private-key]\nafter-safe-line\n"
    assert max_buf <= 512  # bounded memory even for 40 KiB PEM block
    assert dict(redactor.summary().counts)["private-key"] == 1


def test_zero_width_and_nfkc_obfuscated_secrets_and_pem_are_caught() -> None:
    # Insert zero-width spaces inside a GitHub token and a PEM header
    zw_token = "ghp_\u200b" + "A1b2C3d4E5f6\u200bG7h8I9j0K1l2M3n4O5p6Q7r8"
    zw_pem = "-----\u200bBEGIN PRIVATE KEY-----\nSUPERSECRETBODYLINE\n-----END PRIVATE KEY-----\n"
    text = f"leaked {zw_token}\n{zw_pem}clean end\n"
    redacted, summary = _stream_in_chunks(text, 11, overlap_chars=128)
    assert "A1b2C3d4" not in redacted
    assert "SUPERSECRETBODYLINE" not in redacted
    assert "[REDACTED:secret]" in redacted
    assert "[REDACTED:private-key]" in redacted
    assert "clean end" in redacted
    assert summary.total >= 2


def test_private_data_redaction_preserves_approved_placeholders() -> None:
    text = (
        "allowed N0CALL N0TST FN31pr W3C and /home/user/src "
        "blocked 192.168.1.42 100.80.1.2 fd00::1234 box.internal.lan "
        "serial: ABC123999 de K1ABC grid FN42ab /home/alice/repo\n"
    )
    redacted, summary = stdout_dlp.redact_text(text)
    for ok in ("N0CALL", "N0TST", "FN31pr", "W3C", "/home/user/src"):
        assert ok in redacted
    blocked_values = (
        "192.168.1.42",
        "100.80.1.2",
        "fd00::1234",
        "box.internal.lan",
        "ABC123999",
        "K1ABC",
        "FN42ab",
        "alice",
    )
    for secret in blocked_values:
        assert secret not in redacted
    assert "[REDACTED:private-ip]" in redacted
    assert "[REDACTED:private-host]" in redacted
    assert "[REDACTED:machine-id]" in redacted
    assert "[REDACTED:callsign]" in redacted
    assert "[REDACTED:grid-square]" in redacted
    assert "[REDACTED:home-path]" in redacted
    assert summary.redacted


def test_custom_deny_terms_split_across_chunks_and_env_loader(tmp_path: Path) -> None:
    deny_file = tmp_path / "deny.txt"
    deny_file.write_text("# comment\nAcmeSecretProject # inline note\n", encoding="utf-8")
    terms = stdout_dlp.load_private_terms_from_env(
        {"SAFO_DRAFT_DENY": "TopSecretCodename", "SAFO_DRAFT_DENY_FILE": str(deny_file)}
    )
    assert "TopSecretCodename" in terms and "AcmeSecretProject" in terms

    payload = "working on AcmeSecretProject and TopSecretCodename today"
    redacted, summary = _stream_in_chunks(payload, 5, deny_terms=terms, overlap_chars=64)
    assert "AcmeSecretProject" not in redacted
    assert "TopSecretCodename" not in redacted
    assert redacted.count("[REDACTED:private-term]") == 2
    assert "AcmeSecretProject" not in str(summary.to_dict())

    # Symlinked SAFO_DRAFT_DENY_FILE fails closed
    sym = tmp_path / "deny_link.txt"
    sym.symlink_to(deny_file)
    with pytest.raises(ConfigError):
        stdout_dlp.load_private_terms_from_env({"SAFO_DRAFT_DENY_FILE": str(sym)})


def test_redact_stream_and_redact_file_atomic_0600_and_adversarial_refusals(tmp_path: Path) -> None:
    src = io.StringIO(f"start {FAKE_GHP} middle {FAKE_AWS} end")
    dst = io.StringIO()
    summary = stdout_dlp.redact_stream(src, dst, chunk_size=7, overlap_chars=128)
    assert FAKE_GHP not in dst.getvalue() and FAKE_AWS not in dst.getvalue()
    assert summary.total == 2

    # File redaction writes exact 0600 atomically
    in_dir = tmp_path / "in"
    out_dir = tmp_path / "out"
    in_dir.mkdir(mode=0o700)
    out_dir.mkdir(mode=0o700)
    os.chmod(out_dir, 0o700)
    in_file = in_dir / "worker.log"
    out_file = out_dir / "worker.redacted.log"
    in_file.write_text(f"log line {FAKE_GHP}\n", encoding="utf-8")

    f_summary = stdout_dlp.redact_file(in_file, out_file)
    assert f_summary.redacted
    assert stat.S_IMODE(out_file.stat().st_mode) == 0o600
    assert FAKE_GHP not in out_file.read_text(encoding="utf-8")
    assert "[REDACTED:secret]" in out_file.read_text(encoding="utf-8")

    # Symlink source file refused
    sym_in = in_dir / "sym.log"
    sym_in.symlink_to(in_file)
    with pytest.raises(stdout_dlp.DlpRedactionError, match="symbolic link"):
        stdout_dlp.redact_file(sym_in, out_dir / "sym_out.log")

    # FIFO source file refused without hanging
    fifo_in = in_dir / "pipe.log"
    os.mkfifo(fifo_in, 0o600)
    with pytest.raises(stdout_dlp.DlpRedactionError, match="regular file"):
        stdout_dlp.redact_file(fifo_in, out_dir / "pipe_out.log")

    # Oversized source file refused
    with pytest.raises(stdout_dlp.DlpRedactionError, match="limit"):
        stdout_dlp.redact_file(in_file, out_dir / "small.log", max_bytes=5)
