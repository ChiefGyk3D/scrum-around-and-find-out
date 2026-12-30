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

# Synthetic test fixtures (all fake values constructed from parts at run time, matching test_briefscan.py).
FAKE_GHP = "gh" + "p_" + "A1b2C3d4E5f6G7h8I9j0K1l2M3n4O5p6Q7r8"
FAKE_AWS = "AK" + "IA" + "IOSFODNN7EXAMPLE"
FAKE_JWT = ".".join(
    ["ey" + "JhbGciOiJIUzI1NiJ9", "ey" + "JzdWIiOiIxMjM0NTY3ODkwIn0", "SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c"]
)
FAKE_DOPPLER = "dp." + "st." + "AbCdEfGhIjKlMnOpQrStUvWxYz012345"
FAKE_SK = "sk" + "-" + "projTestKey1234567890AbCdEf"
FAKE_URL_CRED = "https://deploy_user:" + "SuperSecretP4ss99" + "@db.example.com/app"
FAKE_ASSIGN = "api_" + "key=" + "Zx9Qp2Lm7Vn4Kr8Ts3Wd1Yf6"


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
    header = "-----BEGIN " + "RSA PRIVATE" + " KEY-----\n"
    key_body = ("MIIEowIBAAKCAQEA7FakeKeyDataLine0123456789abcdef\n") * 800
    footer = "-----END " + "RSA PRIVATE" + " KEY-----\n"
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
    zw_token = "gh" + "p_\u200b" + "A1b2C3d4E5f6\u200bG7h8I9j0K1l2M3n4O5p6Q7r8"
    zw_pem = "-----\u200bBEGIN " + "PRIVATE" + " KEY-----\nSUPERSECRETBODYLINE\n-----END " + "PRIVATE" + " KEY-----\n"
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

    # Path with '..' rejected lexically before abspath resolution
    dotdot_src = Path(f"{in_dir}/sub/../worker.log")
    with pytest.raises(stdout_dlp.DlpRedactionError, match=r"\.\."):
        stdout_dlp.redact_file(dotdot_src, out_dir / "dotdot.log")

    # Hardlinked source file refused (single-link trust check)
    hl_src = in_dir / "worker_hardlink.log"
    os.link(in_file, hl_src)
    with pytest.raises(stdout_dlp.DlpRedactionError, match="hardlinks"):
        stdout_dlp.redact_file(hl_src, out_dir / "hl_out.log")
    hl_src.unlink()


def test_missing_configured_deny_file_fails_closed_and_hardlink_refused(tmp_path: Path) -> None:
    missing = tmp_path / "does_not_exist_deny.txt"
    with pytest.raises(ConfigError, match="does not exist"):
        stdout_dlp.load_private_terms_from_env({"SAFO_DRAFT_DENY_FILE": str(missing)})

    real_deny = tmp_path / "real_deny.txt"
    real_deny.write_text("SecretProjectAlpha\n", encoding="utf-8")
    real_deny.chmod(0o600)
    hardlink = tmp_path / "hardlink_deny.txt"
    os.link(real_deny, hardlink)
    with pytest.raises(ConfigError, match="hardlinks"):
        stdout_dlp.load_private_terms_from_env({"SAFO_DRAFT_DENY_FILE": str(hardlink)})
    hardlink.unlink()

    # Path with '..' rejected before resolution
    with pytest.raises(ConfigError, match=r"\.\."):
        stdout_dlp.load_private_terms_from_env({"SAFO_DRAFT_DENY_FILE": f"{tmp_path}/sub/../real_deny.txt"})

    # Exceeding MAX_DENY_TERMS fails closed instead of silently truncating
    too_many = ",".join(f"term_{i:04d}" for i in range(stdout_dlp.MAX_DENY_TERMS + 1))
    with pytest.raises(ConfigError, match="exceed maximum"):
        stdout_dlp.load_private_terms_from_env({"SAFO_DRAFT_DENY": too_many})


def test_adversarial_zero_width_flood_and_long_multi_anchor_secrets_at_min_overlap() -> None:
    # 1. Zero-width padding exceeding overlap_chars (400 \u200b between prefix and suffix)
    padded_token = "gh" + "p_" + ("\u200b" * 400) + "A1b2C3d4E5f6G7h8I9j0K1l2M3n4O5p6Q7r8"
    padded_pem = (
        "-----"
        + ("\u200b" * 300)
        + "BEGIN "
        + "PRIVATE"
        + " KEY-----\nTOPSECRETKEYBODYLINE\n-----END "
        + "PRIVATE"
        + " KEY-----\n"
    )
    text_zw = f"lead {padded_token} mid\n{padded_pem}end\n"
    redacted_zw, summary_zw = _stream_in_chunks(text_zw, 17, overlap_chars=64)
    assert "ghp_" not in redacted_zw and "A1b2C3d4" not in redacted_zw
    assert "TOPSECRETKEYBODYLINE" not in redacted_zw
    assert "[REDACTED:secret]" in redacted_zw and "[REDACTED:private-key]" in redacted_zw
    assert summary_zw.total >= 2

    # 2. Long multi-anchor JWT (~420 chars) + long URL credential (~140 chars) + long PEM header (~78 chars)
    # streamed at MIN_OVERLAP_CHARS (64) in tiny chunks: opening anchors must NEVER flush early!
    long_jwt = "ey" + "J" + ("A" * 130) + ".ey" + "J" + ("B" * 130) + "." + ("C" * 130)
    long_url = "postgresql://deploy_account_name:" + ("S3cr3tP4ssW0rd" * 7) + "@db.example.com/prod"
    long_pem_hdr = (
        "-----BEGIN "
        + "OPENSSH ENCRYPTED RSA PRIVATE"
        + " KEY BLOCK-----\nKEYMAT12345\n-----END "
        + "OPENSSH ENCRYPTED RSA PRIVATE"
        + " KEY BLOCK-----\n"
    )
    payload = f"start {long_jwt} middle {long_url} next\n{long_pem_hdr}done\n"
    redacted_long, summary_long = _stream_in_chunks(payload, 19, overlap_chars=64)
    assert "eyJ" not in redacted_long
    assert "S3cr3tP4ssW0rd" not in redacted_long
    assert "KEYMAT12345" not in redacted_long
    assert "BEGIN OPENSSH" not in redacted_long
    assert "[REDACTED:jwt]" in redacted_long
    assert "[REDACTED:url-credential]" in redacted_long
    assert "[REDACTED:private-key]" in redacted_long
    assert summary_long.total >= 3


def test_long_home_path_private_host_and_machine_id_at_chunk_size_1_min_overlap() -> None:
    long_user = "a" * 60
    unix_home = f"/home/{long_user}/secret_project"
    win_home = f"C:\\Users\\{long_user}\\Desktop"
    long_host = "alpha-node-01.beta-cluster-02.gamma-zone-03.delta-tier-04.internal.lan"
    long_serial = "serial number: " + ("9" * 35) + "AB"
    payload = f"u={unix_home} w={win_home} h={long_host} s={long_serial} tail\n"

    redacted, summary = _stream_in_chunks(payload, 1, overlap_chars=64)
    assert long_user not in redacted
    assert "alpha-node-01" not in redacted
    assert "internal.lan" not in redacted
    assert ("9" * 20) not in redacted
    assert "[REDACTED:home-path]" in redacted
    assert "[REDACTED:private-host]" in redacted
    assert "[REDACTED:machine-id]" in redacted
    assert summary.total >= 4


def test_bearer_and_basic_alphabetic_tokens_redacted_without_digit_requirement() -> None:
    alpha_bearer = "Bearer " + "abcdefgh" + "ijklmnop"
    alpha_basic = "Basic " + "YWJjZGVm" + "YWJjZGVm"
    sample = f"h1={alpha_bearer} h2={alpha_basic} prose=Basic info and Bearer of news\n"

    redacted, summary = stdout_dlp.redact_text(sample)
    assert "abcdefghijklmnop" not in redacted
    assert "YWJjZGVm" not in redacted
    assert "Basic info" in redacted
    assert "Bearer of news" in redacted
    assert redacted.count("[REDACTED:bearer]") == 2
    assert summary.total == 2

    streamed, s_sum = _stream_in_chunks(sample, 5, overlap_chars=64)
    assert "abcdefghijklmnop" not in streamed
    assert "YWJjZGVm" not in streamed
    assert "Basic info" in streamed
    assert "Bearer of news" in streamed
    assert streamed.count("[REDACTED:bearer]") == 2
    assert s_sum.total == 2


def test_oversized_token_past_max_token_hold_drains_suffix_without_echo() -> None:
    # Build oversized (> MAX_TOKEN_HOLD=1024) tokens at runtime so zero static token literals appear.
    long_ghp = "ghp" + "_" + ("A" * 1600) + "TailSecretZ9"
    long_bearer = "Bearer " + ("Q" * 1600) + "OpaqueEndMarker"
    long_basic = "Basic " + ("Y" * 1600) + "=="
    payload_ghp = f"lead {long_ghp}. ok\n"
    payload_bearer = f"lead {long_bearer} done\n"
    payload_basic = f"lead {long_basic}. end\n"

    for chunk_size in (7, 64, 300):
        out_ghp, sum_ghp = _stream_in_chunks(payload_ghp, chunk_size, overlap_chars=64)
        assert out_ghp == "lead [REDACTED:secret]. ok\n"
        assert "AAAA" not in out_ghp and "TailSecretZ9" not in out_ghp
        assert sum_ghp.total == 1

        out_bearer, sum_bearer = _stream_in_chunks(payload_bearer, chunk_size, overlap_chars=64)
        assert out_bearer == "lead [REDACTED:bearer] done\n"
        assert "QQQQ" not in out_bearer and "OpaqueEndMarker" not in out_bearer
        assert sum_bearer.total == 1

        out_basic, sum_basic = _stream_in_chunks(payload_basic, chunk_size, overlap_chars=64)
        assert out_basic == "lead [REDACTED:bearer]. end\n"
        assert "YYYY" not in out_basic
        assert sum_basic.total == 1


def test_oversized_assignment_punctuation_and_nfkc_continuation_drained_without_echo() -> None:
    # 1. Oversized assignment value with '!' continuation past MAX_TOKEN_HOLD must drain completely.
    long_assign = "token=" + ("Ab9+/xY7" * 160) + "!K9mP"
    payload_assign = f"lead {long_assign} tail\n"

    # 2. Oversized Bearer token with full-width NFKC tail (U+FF26 + 'GHIJ') past MAX_TOKEN_HOLD must drain completely.
    fullwidth_f = chr(0xFF26)
    long_nfkc_bearer = "Bearer " + ("A" * 1200) + fullwidth_f + "GHIJ"
    payload_nfkc = f"lead {long_nfkc_bearer} tail\n"

    for chunk_size in (17, 64, 256):
        out_assign, sum_assign = _stream_in_chunks(payload_assign, chunk_size, overlap_chars=64)
        assert out_assign == "lead token=[REDACTED:assignment] tail\n"
        assert "!K9mP" not in out_assign and "Ab9+/xY7" not in out_assign
        assert sum_assign.total == 1

        out_nfkc, sum_nfkc = _stream_in_chunks(payload_nfkc, chunk_size, overlap_chars=64)
        assert out_nfkc == "lead [REDACTED:bearer] tail\n"
        assert fullwidth_f not in out_nfkc and "GHIJ" not in out_nfkc
        assert sum_nfkc.total == 1

    # 3. Oversized assignment starting with 'eyJ' must still use assignment charset (draining '!Tail9zQ8').
    eyj_assign = "token=" + "ey" + "J" + ("Ab9+/xY7" * 140) + "!Tail9zQ8"
    payload_eyj = f"lead {eyj_assign}\n"
    for chunk_size in (19, 64, 256):
        out_eyj, sum_eyj = _stream_in_chunks(payload_eyj, chunk_size, overlap_chars=64)
        assert out_eyj == "lead token=[REDACTED:assignment]\n"
        assert "!Tail9zQ8" not in out_eyj and "eyJ" not in out_eyj
        assert sum_eyj.total == 1


def test_overlapping_detectors_union_continuation_predicates_across_max_token_hold() -> None:
    # Build overlapping multi-detector tokens (> MAX_TOKEN_HOLD) at runtime so zero static token literals appear.
    jwt_prefix = "ey" + "JA1b2C3d4E5f6." + "ey" + "JF7g8H9i0J1k2."
    ghp_prefix = "ghp" + "_"
    tail = "!Tail9zQ8"

    cases = [
        (f"token={jwt_prefix}" + ("C7dK8LmN9P_" * 110) + f"{tail}\n", "token=[REDACTED:jwt]\n"),
        (f"token={ghp_prefix}" + ("A1b2C3d4" * 160) + f"{tail}\n", "token=[REDACTED:secret]\n"),
        (
            f"Authorization: Bearer {jwt_prefix}" + ("C7dK8LmN9P_" * 110) + f"{tail} done\n",
            "[REDACTED:jwt] done\n",
        ),
        (
            f"Authorization: Bearer {ghp_prefix}" + ("A1b2C3d4" * 160) + f"{tail} done\n",
            "[REDACTED:secret] done\n",
        ),
    ]
    for payload, expected in cases:
        for chunk_size in (23, 64, 256):
            out, summary = _stream_in_chunks(payload, chunk_size, overlap_chars=64)
            assert out == expected
            assert tail not in out
            assert "C7dK8LmN9P_" not in out and "A1b2C3d4" not in out
            assert summary.total == 1


def test_trailing_invisible_char_on_split_token_and_long_jwt_over_700_chars() -> None:
    zwsp = chr(0x200B)
    # 1. R1: token ending with trailing U+200B right at a chunk boundary (both < and > MAX_TOKEN_HOLD)
    # must NOT emit early and leak the next chunk's suffix.
    for body_len in (700, 1200):
        redactor = stdout_dlp.StreamRedactor(overlap_chars=64)
        part1 = "lead " + "ghp" + "_" + ("A" * body_len) + zwsp
        part2 = "TailSecretZ9 done\n"
        out = redactor.feed(part1) + redactor.feed(part2) + redactor.flush()
        assert out == "lead [REDACTED:secret] done\n"
        assert "TailSecretZ9" not in out and "AAAA" not in out
        assert redactor.summary().total == 1

    # 2. R2: real-world 900+ char JWT split across small chunks at MIN_OVERLAP_CHARS (64)
    # must hold its opening anchor up to MAX_ANCHOR_LOOKBACK (4096) and redact completely.
    long_jwt = "ey" + "J" + ("A" * 300) + ".ey" + "J" + ("B" * 300) + "." + ("C" * 300)
    out_jwt, sum_jwt = _stream_in_chunks(f"start {long_jwt} end\n", 19, overlap_chars=64)
    assert out_jwt == "start [REDACTED:jwt] end\n"
    assert "eyJ" not in out_jwt and ("A" * 50) not in out_jwt and ("C" * 50) not in out_jwt
    assert sum_jwt.total == 1


def test_oversized_jwt_first_segment_over_4096_fails_closed_with_bounded_memory() -> None:
    # R1-long-jwt: first JWT segment exceeding MAX_ANCHOR_LOOKBACK (4096) fed in small or large chunks
    # must fail closed as [REDACTED:jwt] and drain remaining _CONT_JWT chars without leaking prefix or suffix.
    huge_jwt = "ey" + "J" + ("A" * 4500) + ".ey" + "J" + ("B" * 32) + "." + ("C" * 32)
    payload = f"lead {huge_jwt} tail\n"

    for chunk_size in (19, 64, 512, 5000):
        redactor = stdout_dlp.StreamRedactor(overlap_chars=64)
        pieces: list[str] = []
        max_buf = 0
        for i in range(0, len(payload), chunk_size):
            pieces.append(redactor.feed(payload[i : i + chunk_size]))
            max_buf = max(max_buf, len(redactor._buf))
        pieces.append(redactor.flush())
        out = "".join(pieces)
        assert out == "lead [REDACTED:jwt] tail\n"
        assert "eyJ" not in out and ("A" * 20) not in out and ("B" * 10) not in out and ("C" * 10) not in out
        assert dict(redactor.summary().counts) == {"jwt": 1}
        if chunk_size <= 64:
            assert max_buf <= stdout_dlp.MAX_ANCHOR_LOOKBACK + 128

    # Short non-JWT eyJ text must still pass through unredacted (no false positive).
    benign = "lead eyJshortnonjwt tail\n"
    benign_out, benign_sum = _stream_in_chunks(benign, 7, overlap_chars=64)
    assert benign_out == benign
    assert benign_sum.total == 0


def test_invalid_deny_term_length_fails_closed_without_echo(tmp_path: Path) -> None:
    # R1-deny-length: non-empty deny terms shorter than 3 or longer than MAX_DENY_TERM_LEN must raise ConfigError
    # without echoing the raw term, while empty/blank strings remain ignored.
    short_term = "q9"
    long_term = "Z" * (stdout_dlp.MAX_DENY_TERM_LEN + 1)

    with pytest.raises(ConfigError) as short_exc:
        stdout_dlp.StreamRedactor(deny_terms=[short_term])
    assert short_term not in str(short_exc.value)

    with pytest.raises(ConfigError) as long_exc:
        stdout_dlp.StreamRedactor(deny_terms=[long_term])
    assert "ZZZ" not in str(long_exc.value)

    # Empty/blank strings are still skipped cleanly.
    ok_redactor = stdout_dlp.StreamRedactor(deny_terms=["", "   ", "ValidTerm"])
    out = ok_redactor.feed("hit ValidTerm ok") + ok_redactor.flush()
    assert out == "hit [REDACTED:private-term] ok"

    # SAFO_DRAFT_DENY and SAFO_DRAFT_DENY_FILE fail closed on out-of-range term lengths too.
    with pytest.raises(ConfigError) as env_short:
        stdout_dlp.load_private_terms_from_env({"SAFO_DRAFT_DENY": f"ValidTerm,{short_term}"})
    assert short_term not in str(env_short.value)

    with pytest.raises(ConfigError) as env_long:
        stdout_dlp.load_private_terms_from_env({"SAFO_DRAFT_DENY": long_term})
    assert "ZZZ" not in str(env_long.value)

    short_file = tmp_path / "short_deny.txt"
    short_file.write_text(f"# comment\n{short_term}\n", encoding="utf-8")
    short_file.chmod(0o600)
    with pytest.raises(ConfigError) as file_short:
        stdout_dlp.load_private_terms_from_env({"SAFO_DRAFT_DENY_FILE": str(short_file)})
    assert short_term not in str(file_short.value)

    long_file = tmp_path / "long_deny.txt"
    long_file.write_text(f"{long_term}\n", encoding="utf-8")
    long_file.chmod(0o600)
    with pytest.raises(ConfigError) as file_long:
        stdout_dlp.load_private_terms_from_env({"SAFO_DRAFT_DENY_FILE": str(long_file)})
    assert "ZZZ" not in str(file_long.value)
