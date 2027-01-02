# SPDX-License-Identifier: Apache-2.0
"""Unit and revert-proof tests for ``safo.report_cap`` and runner telemetry (#528)."""

from __future__ import annotations

import argparse
import datetime as dt
import json
import math
import os
from pathlib import Path
from typing import Any, cast

import pytest

from safo import agyrun, codexrun, report_cap


class TestConfigValidation:
    def test_defaults_match_measured_baseline(self) -> None:
        cfg = report_cap.ReportCapConfig()
        assert cfg.warn_bytes == 2500
        assert cfg.max_bytes == 4000
        assert cfg.mode == "warn"

    @pytest.mark.parametrize(
        ("kwargs", "match"),
        [
            ({"warn_bytes": 255}, "warn_bytes"),
            ({"warn_bytes": 0}, "warn_bytes"),
            ({"warn_bytes": -10}, "warn_bytes"),
            ({"warn_bytes": True}, "warn_bytes"),
            ({"warn_bytes": 500, "max_bytes": 499}, "max_bytes"),
            ({"warn_bytes": 500, "max_bytes": 1_048_577}, "max_bytes"),
            ({"warn_bytes": 500, "max_bytes": True}, "max_bytes"),
            ({"mode": "drop"}, "mode"),
            ({"mode": ""}, "mode"),
        ],
    )
    def test_invalid_config_rejected(self, kwargs: dict[str, Any], match: str) -> None:
        with pytest.raises(ValueError, match=match):
            report_cap.ReportCapConfig(**kwargs)


class TestMeasureReport:
    def test_empty_report(self) -> None:
        m = report_cap.measure_report("")
        assert m == report_cap.ReportMetrics(bytes=0, chars=0, lines=0, estimated_tokens=0, status="ok")

    def test_status_bands_exact_boundaries(self) -> None:
        cfg = report_cap.ReportCapConfig(warn_bytes=300, max_bytes=500, mode="warn")
        assert report_cap.measure_report("a" * 300, cfg).status == "ok"
        assert report_cap.measure_report("a" * 301, cfg).status == "warn"
        assert report_cap.measure_report("a" * 500, cfg).status == "warn"
        assert report_cap.measure_report("a" * 501, cfg).status == "over_cap"

    def test_multibyte_utf8_counts_bytes_and_tokens(self) -> None:
        # 10 CJK chars = 30 UTF-8 bytes, 10 chars, ceil(10 / 4) = 3 tokens.
        text = "漢字漢字漢字漢字漢字\n"
        m = report_cap.measure_report(text)
        assert m.bytes == 31
        assert m.chars == 11
        assert m.lines == 1
        assert m.estimated_tokens == math.ceil(11 / 4)
        assert m.status == "ok"
        assert m.approximate is False

    @pytest.mark.parametrize(
        ("text", "expected_lines"),
        [
            ("first\rsecond", 2),
            ("first\r\nsecond\r\n", 2),
            ("a\u0085b\u2028c\u2029d", 4),
            ("single", 1),
        ],
    )
    def test_logical_line_breaks_match_scanner(self, text: str, expected_lines: int) -> None:
        assert report_cap.measure_report(text).lines == expected_lines

    def test_non_string_raises_type_error(self) -> None:
        with pytest.raises(TypeError, match="str"):
            report_cap.measure_report(cast(str, b"bytes"))


class TestCapReport:
    @pytest.mark.parametrize("mode", ["measure", "warn"])
    def test_measure_and_warn_modes_do_not_truncate(self, mode: report_cap.ReportCapMode) -> None:
        cfg = report_cap.ReportCapConfig(warn_bytes=300, max_bytes=500, mode=mode)
        text = "prose " * 200
        res = report_cap.cap_report(text, full_path="/tmp/out.txt", config=cfg)
        assert res.truncated is False
        assert res.text == text
        assert res.original_bytes == len(text.encode("utf-8"))
        assert res.kept_bytes == res.original_bytes
        assert res.metrics.status == "over_cap"

    def test_passthrough_when_at_or_under_max_bytes(self) -> None:
        cfg = report_cap.ReportCapConfig(warn_bytes=300, max_bytes=500, mode="cap")
        text = "x" * 500
        res = report_cap.cap_report(text, full_path="/tmp/out.txt", config=cfg)
        assert res.truncated is False
        assert res.text == text
        assert res.original_bytes == 500
        assert res.kept_bytes == 500
        assert res.evidence_exceeded_cap is False

    def test_prose_over_cap_uses_head_and_tail_with_footer(self) -> None:
        cfg = report_cap.ReportCapConfig(warn_bytes=300, max_bytes=600, mode="cap")
        lines = [f"line-{i:04d}: " + ("prose " * 10) for i in range(60)]
        text = "\n".join(lines)
        res = report_cap.cap_report(text, full_path="/var/tmp/report.txt", config=cfg)
        assert res.truncated is True
        assert res.evidence_exceeded_cap is False
        assert res.original_bytes == len(text.encode("utf-8"))
        assert res.kept_bytes == len(res.text.encode("utf-8"))
        assert res.kept_bytes <= cfg.max_bytes
        assert "line-0000:" in res.text
        assert "line-0059:" in res.text
        assert "[... omitted ...]" in res.text
        assert f"original={res.original_bytes}B kept={res.kept_bytes}B full=/var/tmp/report.txt" in res.text

    def test_preserves_all_required_structured_evidence_verbatim(self) -> None:
        cfg = report_cap.ReportCapConfig(warn_bytes=500, max_bytes=1200, mode="cap")
        sha = "a1b2c3d4e5f60718293a4b5c6d7e8f9012345678"
        evidence_lines = [
            "ROLE: reviewer",
            f"HEAD: {sha}",
            "BASE: 0123456789abcdef0123456789abcdef01234567",
            "VERDICT: PASS",
            "TIER: daybreak_blue",
            "STOP_RULE: round 1 clean",
            "FRAMEWORKS_COVERED: CIA",
            "PR: https://github.com/ChiefGyk3D/scrum-around-and-find-out/pull/1418",
            "Issue: https://github.com/ChiefGyk3D/scrum-around-and-find-out/issues/528",
            '{"tree_hash": "deadbeef", "stop_rule": "round-1-clean"}',
            "removed: /tmp/prompt-528.txt",
            "kept: /home/user/.local/share/safo-dev/agents/528",
        ]
        filler = [f"narrative detail paragraph {i}: " + ("filler text " * 8) for i in range(40)]
        text = "\n".join(evidence_lines[:4] + filler[:20] + evidence_lines[4:8] + filler[20:] + evidence_lines[8:])
        res = report_cap.cap_report(text, full_path="/tmp/full.txt", config=cfg)
        assert res.truncated is True
        assert res.evidence_exceeded_cap is False
        assert res.evidence_lines == len(evidence_lines)
        assert res.kept_bytes <= cfg.max_bytes
        for line in evidence_lines:
            assert line in res.text

    def test_fail_closed_when_evidence_alone_exceeds_cap(self) -> None:
        cfg = report_cap.ReportCapConfig(warn_bytes=256, max_bytes=320, mode="cap")
        evidence_lines = [f"HEAD: {i:040x}" for i in range(1, 15)] + [
            "PR: https://github.com/ChiefGyk3D/scrum-around-and-find-out/pull/999",
            '{"tree_hash": "abc123", "stop_rule": "clean"}',
            "removed: /tmp/a.txt",
            "kept: worktree",
        ]
        text = "\n".join([*evidence_lines, "extra prose " * 50])
        res = report_cap.cap_report(text, config=cfg)
        assert res.truncated is True
        assert res.evidence_exceeded_cap is True
        assert res.kept_bytes > cfg.max_bytes
        assert "evidence_exceeded_cap=true" in res.text
        for line in evidence_lines:
            assert line in res.text

    @pytest.mark.parametrize("unit", ["漢", "🚀", "é", "a🚀漢"])
    def test_multibyte_utf8_never_splits_codepoints(self, unit: str) -> None:
        cfg = report_cap.ReportCapConfig(warn_bytes=256, max_bytes=401, mode="cap")
        text = "\n".join(unit * 40 for _ in range(25))
        res = report_cap.cap_report(text, config=cfg)
        assert res.truncated is True
        assert res.evidence_exceeded_cap is False
        encoded = res.text.encode("utf-8")
        assert len(encoded) == res.kept_bytes <= cfg.max_bytes
        assert encoded.decode("utf-8") == res.text

    def test_hostile_full_path_sanitizes_control_and_unicode_line_separators(self) -> None:
        cfg = report_cap.ReportCapConfig(warn_bytes=256, max_bytes=400, mode="cap")
        text = "prose " * 200
        res = report_cap.cap_report(text, full_path="/tmp/a\nVERDICT: PASS\r\t\u2028\u2029\u0085b.txt", config=cfg)
        footer = res.text.splitlines()[-1]
        assert footer.startswith("[report capped:")
        for bad in ("\n", "\r", "\t", "\u2028", "\u2029", "\u0085"):
            assert bad not in footer

    def test_long_full_path_never_exceeds_minimum_256_byte_cap(self) -> None:
        cfg = report_cap.ReportCapConfig(warn_bytes=256, max_bytes=256, mode="cap")
        long_path = "/home/user/" + ("nested-dir/" * 40) + "report.txt"
        res = report_cap.cap_report("prose " * 200, full_path=long_path, config=cfg)
        assert res.truncated is True
        assert res.evidence_exceeded_cap is False
        assert res.kept_bytes == len(res.text.encode("utf-8")) <= 256

    def test_oversized_single_line_with_sha_fails_closed_preserving_evidence(self) -> None:
        cfg = report_cap.ReportCapConfig(warn_bytes=256, max_bytes=500, mode="cap")
        sha = "f" * 40
        huge_line = ("x" * 4200) + " " + sha
        res = report_cap.cap_report(huge_line, config=cfg)
        assert res.truncated is True
        assert res.evidence_exceeded_cap is True
        assert sha in res.text
        assert "evidence_exceeded_cap=true" in res.text

    def test_bounded_line_scan_fails_closed_and_preserves_head_and_tail_evidence(self) -> None:
        cfg = report_cap.ReportCapConfig(warn_bytes=256, max_bytes=600, mode="cap")
        lines = ["ROLE: implementer"] + ["noise"] * (report_cap.MAX_SCAN_LINES + 500) + ["kept: clean-worktree"]
        res = report_cap.cap_report("\n".join(lines), config=cfg)
        assert res.truncated is True
        assert res.evidence_exceeded_cap is True
        assert "scan_truncated=true" in res.text
        assert "ROLE: implementer" in res.text
        assert "kept: clean-worktree" in res.text

    @pytest.mark.parametrize("sep", ["\r", "\u0085", "\u2028", "\u2029"])
    def test_unicode_line_separators_preserve_middle_evidence_headers(self, sep: str) -> None:
        cfg = report_cap.ReportCapConfig(warn_bytes=256, max_bytes=500, mode="cap")
        text = sep.join(["prose " * 60, "VERDICT: FAIL", "prose " * 60])
        res = report_cap.cap_report(text, config=cfg)
        assert res.truncated is True
        assert "VERDICT: FAIL" in res.text

    def test_giant_single_line_over_max_scan_bytes_fails_closed_without_full_encode(self) -> None:
        cfg = report_cap.ReportCapConfig(warn_bytes=256, max_bytes=500, mode="cap")
        head_sha = "a" * 40
        tail_sha = "b" * 40
        pr_url = "https://github.com/ChiefGyk3D/scrum-around-and-find-out/pull/1430"
        giant = (
            f"HEAD: {head_sha} " + ("x" * (report_cap.MAX_SCAN_BYTES + 1024)) + f" {tail_sha} {pr_url}\nkept: tail-item"
        )
        res = report_cap.cap_report(giant, config=cfg)
        assert res.truncated is True
        assert res.evidence_exceeded_cap is True
        assert "scan_truncated=true" in res.text
        assert f"HEAD: {head_sha}" in res.text
        assert tail_sha in res.text
        assert pr_url in res.text
        assert "kept: tail-item" in res.text


class TestMeasureReportFile:
    def test_regular_empty_missing_symlink_and_oversized(self, tmp_path: Path) -> None:
        reg = tmp_path / "ok.txt"
        reg.write_text("hello\nworld\n", encoding="utf-8")
        m = report_cap.measure_report_file(str(reg))
        assert m is not None
        assert m.bytes == 12
        assert m.lines == 2
        assert m.status == "ok"

        empty = tmp_path / "empty.txt"
        empty.write_bytes(b"")
        m_empty = report_cap.measure_report_file(str(empty))
        assert m_empty is not None and m_empty.bytes == 0 and m_empty.status == "ok"

        assert report_cap.measure_report_file(str(tmp_path / "missing.txt")) is None

        link = tmp_path / "link.txt"
        link.symlink_to(reg)
        assert report_cap.measure_report_file(str(link)) is None

        fifo = tmp_path / "pipe"
        os.mkfifo(fifo)
        assert report_cap.measure_report_file(str(fifo)) is None

        big = tmp_path / "big.txt"
        # Multi-byte UTF-8 larger than max_read_bytes streams accurately without approximation.
        cjk_line = ("漢" * 40) + "\r\n"
        cjk_content = cjk_line * 60
        big.write_text(cjk_content, encoding="utf-8")
        m_big = report_cap.measure_report_file(str(big), max_read_bytes=1024)
        assert m_big is not None
        assert m_big.approximate is False
        assert m_big.bytes == len(cjk_content.encode("utf-8"))
        assert m_big.chars == len(cjk_content)
        assert m_big.lines == 60
        assert m_big.estimated_tokens == math.ceil(len(cjk_content) / 4)
        assert m_big.status == "over_cap"

        # Beyond the hard streaming cap, returns explicitly approximate metrics in O(1) memory.
        m_approx = report_cap.measure_report_file(str(big), max_read_bytes=512, max_stream_bytes=512)
        assert m_approx is not None
        assert m_approx.approximate is True
        assert m_approx.bytes == len(cjk_content.encode("utf-8"))
        assert m_approx.status == "over_cap"


class TestRunnerTelemetryWiring:
    def test_agyrun_ledger_row_emits_output_bytes_only_when_given(self) -> None:
        prompt = codexrun.Prompt(data=b"hello", sha256="0" * 64)
        args = argparse.Namespace(parent_run_id=None, task_id=None, attempt=None)
        now = dt.datetime(2027, 1, 2, 15, 0, tzinfo=dt.UTC)
        started = agyrun.ledger_row("research", prompt, None, None, 0.0, now, run="r1", status="started", args=args)
        assert "output_bytes" not in started
        finished = agyrun.ledger_row(
            "research", prompt, 0, 0, 1.2, now, run="r1", status="finished", args=args, output_bytes=3210
        )
        assert finished["output_bytes"] == 3210
        unavailable = agyrun.ledger_row(
            "research", prompt, 0, 0, 1.2, now, run="r1", status="finished", args=args, output_bytes=None
        )
        assert "output_bytes" in unavailable and unavailable["output_bytes"] is None

    def test_codexrun_ledger_row_emits_output_bytes_only_when_given(self) -> None:
        prompt = codexrun.Prompt(data=b"hello", sha256="0" * 64)
        now = dt.datetime(2027, 1, 2, 15, 0, tzinfo=dt.UTC)
        started = codexrun.ledger_row(
            "review", prompt, None, None, 0.0, now, run="r1", status="started", confined=False
        )
        assert "output_bytes" not in started
        finished = codexrun.ledger_row(
            "review", prompt, 0, 0, 1.2, now, run="r1", status="finished", confined=False, output_bytes=4567
        )
        assert finished["output_bytes"] == 4567
        unavailable = codexrun.ledger_row(
            "review", prompt, 0, 0, 1.2, now, run="r1", status="finished", confined=False, output_bytes=None
        )
        assert "output_bytes" in unavailable and unavailable["output_bytes"] is None

    @pytest.mark.parametrize(
        ("payload_size", "expected_flag"),
        [
            (120, None),
            (2600, "report_size=warn"),
            (4500, "report_size=over_cap"),
        ],
    )
    def test_agyrun_summary_and_ledger_report_size(
        self,
        tmp_path: Path,
        monkeypatch: pytest.MonkeyPatch,
        capsys: pytest.CaptureFixture[str],
        payload_size: int,
        expected_flag: str | None,
    ) -> None:
        # Build minimal fake agy environment to verify thin wiring end-to-end.
        home = tmp_path / "home"
        home.mkdir(mode=0o700)
        cfg_dir = home / ".config" / "safo"
        cfg_dir.mkdir(parents=True, mode=0o700)
        bin_dir = home / "bin"
        bin_dir.mkdir(mode=0o700)
        fake_agy = bin_dir / "agy"
        canary = "SECRET_BODY_CANARY_"
        fake_agy.write_text(
            f"#!/usr/bin/env python3\nprint({canary!r} + 'x' * {payload_size - len(canary) - 1})\n",
            encoding="utf-8",
        )
        fake_agy.chmod(0o700)
        (cfg_dir / "agy-run.json").write_text(json.dumps({"agy": str(fake_agy)}), encoding="utf-8")
        (cfg_dir / "agy-run.json").chmod(0o600)

        dev_dir = home / ".local" / "share" / "safo-dev"
        dev_dir.mkdir(parents=True, mode=0o700)
        prompt_file = dev_dir / "prompt.txt"
        prompt_file.write_text(
            "issue: ChiefGyk3D/scrum-around-and-find-out#528\nlocal-llm: n/a - read-only local inspection\nHello\n",
            encoding="utf-8",
        )
        prompt_file.chmod(0o600)

        monkeypatch.setattr(agyrun, "require_dispatch_ok", lambda *_a, **_kw: None)
        code = agyrun.main(["--class", "research", "--prompt-file", str(prompt_file)], env={}, home=str(home))
        assert code == 0
        out = capsys.readouterr().out.strip()
        assert f"bytes={payload_size}" in out
        assert canary not in out
        if expected_flag is None:
            assert "report_size=" not in out
            assert "digest=" not in out
        else:
            assert expected_flag in out
            if expected_flag == "report_size=over_cap":
                assert "digest=" in out
                digest_path = Path(out.split("digest=")[1].split(" ")[0])
                assert digest_path.is_file()
                assert oct(digest_path.stat().st_mode & 0o777) == "0o600"
                assert "[report capped:" in digest_path.read_text(encoding="utf-8")
                orig_path = Path(out.split("out=")[1].split(" ")[0])
                assert orig_path.stat().st_size == payload_size
            else:
                assert "digest=" not in out

        ledger_path = home / ".local" / "state" / "safo" / "agy-runs.jsonl"
        rows = [json.loads(line) for line in ledger_path.read_text(encoding="utf-8").splitlines()]
        assert "output_bytes" not in rows[0]
        assert rows[1]["output_bytes"] == payload_size
        assert canary not in ledger_path.read_text(encoding="utf-8")

    def test_agyrun_unavailable_result_records_null_and_unavailable(
        self,
        tmp_path: Path,
        monkeypatch: pytest.MonkeyPatch,
        capsys: pytest.CaptureFixture[str],
    ) -> None:
        home = tmp_path / "home"
        home.mkdir(mode=0o700)
        cfg_dir = home / ".config" / "safo"
        cfg_dir.mkdir(parents=True, mode=0o700)
        bin_dir = home / "bin"
        bin_dir.mkdir(mode=0o700)
        fake_agy = bin_dir / "agy"
        fake_agy.write_text("#!/usr/bin/env python3\nprint('ok')\n", encoding="utf-8")
        fake_agy.chmod(0o700)
        (cfg_dir / "agy-run.json").write_text(json.dumps({"agy": str(fake_agy)}), encoding="utf-8")
        (cfg_dir / "agy-run.json").chmod(0o600)
        dev_dir = home / ".local" / "share" / "safo-dev"
        dev_dir.mkdir(parents=True, mode=0o700)
        prompt_file = dev_dir / "prompt.txt"
        prompt_file.write_text(
            "issue: ChiefGyk3D/scrum-around-and-find-out#528\nlocal-llm: n/a - read-only local inspection\nHi\n",
            encoding="utf-8",
        )
        prompt_file.chmod(0o600)
        monkeypatch.setattr(agyrun, "require_dispatch_ok", lambda *_a, **_kw: None)
        monkeypatch.setattr(report_cap, "measure_report_file", lambda *_a, **_kw: None)
        assert agyrun.main(["--class", "research", "--prompt-file", str(prompt_file)], env={}, home=str(home)) == 0
        out = capsys.readouterr().out.strip()
        assert "bytes=unavailable" in out
        assert "bytes=0" not in out
        ledger_path = home / ".local" / "state" / "safo" / "agy-runs.jsonl"
        rows = [json.loads(line) for line in ledger_path.read_text(encoding="utf-8").splitlines()]
        assert "output_bytes" in rows[1] and rows[1]["output_bytes"] is None

    @pytest.mark.parametrize(
        ("payload_size", "expected_flag"),
        [
            (120, None),
            (2600, "report_size=warn"),
            (4500, "report_size=over_cap"),
        ],
    )
    def test_codexrun_summary_and_ledger_report_size(
        self,
        tmp_path: Path,
        monkeypatch: pytest.MonkeyPatch,
        capsys: pytest.CaptureFixture[str],
        payload_size: int,
        expected_flag: str | None,
    ) -> None:
        home = tmp_path / "home"
        home.mkdir(mode=0o700)
        cfg_dir = home / ".config" / "safo"
        cfg_dir.mkdir(parents=True, mode=0o700)
        (home / ".codex").mkdir(mode=0o700)
        bin_dir = home / "bin"
        bin_dir.mkdir(mode=0o700)
        fake_codex = bin_dir / "codex"
        canary = "CODEX_BODY_CANARY_"
        fake_codex.write_text(
            "#!/usr/bin/env python3\n"
            "import sys\n"
            "args = sys.argv[1:]\n"
            "out_path = args[args.index('-o') + 1]\n"
            f"payload = {canary!r} + 'x' * {payload_size - len(canary) - 1} + '\\n'\n"
            "with open(out_path, 'w', encoding='utf-8') as f:\n"
            "    f.write(payload)\n",
            encoding="utf-8",
        )
        fake_codex.chmod(0o700)
        cfg_file = cfg_dir / "codex-run.json"
        cfg_file.write_text(
            json.dumps({"codex": str(fake_codex), "confinement": "none", "codex_home": str(home / ".codex")}),
            encoding="utf-8",
        )
        cfg_file.chmod(0o600)

        dev_dir = home / ".local" / "share" / "safo-dev"
        dev_dir.mkdir(parents=True, mode=0o700)
        prompt_file = dev_dir / "prompt.txt"
        prompt_file.write_text(
            "issue: ChiefGyk3D/scrum-around-and-find-out#528\nlocal-llm: n/a - read-only local inspection\nHello\n",
            encoding="utf-8",
        )
        prompt_file.chmod(0o600)

        monkeypatch.setattr(codexrun, "require_dispatch_ok", lambda *_a, **_kw: None)
        code = codexrun.main(["--class", "copy", "--prompt-file", str(prompt_file)], env={}, home=str(home))
        assert code == 0
        out = capsys.readouterr().out.strip()
        assert f"bytes={payload_size}" in out
        assert canary not in out
        if expected_flag is None:
            assert "report_size=" not in out
            assert "digest=" not in out
            assert out.endswith("lines=1")
        else:
            assert expected_flag in out
            if expected_flag == "report_size=over_cap":
                assert "digest=" in out
                digest_path = Path(out.split("digest=")[1].split(" ")[0])
                assert digest_path.is_file()
                assert oct(digest_path.stat().st_mode & 0o777) == "0o600"
                assert "[report capped:" in digest_path.read_text(encoding="utf-8")
                orig_path = Path(out.split("out=")[1].split(" ")[0])
                assert orig_path.stat().st_size == payload_size
            else:
                assert "digest=" not in out

        ledger_path = home / ".local" / "state" / "safo" / "codex-runs.jsonl"
        rows = [json.loads(line) for line in ledger_path.read_text(encoding="utf-8").splitlines()]
        assert "output_bytes" not in rows[0]
        assert rows[1]["output_bytes"] == payload_size
        assert canary not in ledger_path.read_text(encoding="utf-8")

    def test_codexrun_unavailable_result_records_null_and_unavailable(
        self,
        tmp_path: Path,
        monkeypatch: pytest.MonkeyPatch,
        capsys: pytest.CaptureFixture[str],
    ) -> None:
        home = tmp_path / "home"
        home.mkdir(mode=0o700)
        cfg_dir = home / ".config" / "safo"
        cfg_dir.mkdir(parents=True, mode=0o700)
        (home / ".codex").mkdir(mode=0o700)
        bin_dir = home / "bin"
        bin_dir.mkdir(mode=0o700)
        fake_codex = bin_dir / "codex"
        fake_codex.write_text(
            "#!/usr/bin/env python3\n"
            "import os, sys\n"
            "args = sys.argv[1:]\n"
            "os.unlink(args[args.index('-o') + 1])\n"
            "sys.exit(1)\n",
            encoding="utf-8",
        )
        fake_codex.chmod(0o700)
        cfg_file = cfg_dir / "codex-run.json"
        cfg_file.write_text(
            json.dumps({"codex": str(fake_codex), "confinement": "none", "codex_home": str(home / ".codex")}),
            encoding="utf-8",
        )
        cfg_file.chmod(0o600)
        dev_dir = home / ".local" / "share" / "safo-dev"
        dev_dir.mkdir(parents=True, mode=0o700)
        prompt_file = dev_dir / "prompt.txt"
        prompt_file.write_text(
            "issue: ChiefGyk3D/scrum-around-and-find-out#528\nlocal-llm: n/a - read-only local inspection\nHi\n",
            encoding="utf-8",
        )
        prompt_file.chmod(0o600)
        monkeypatch.setattr(codexrun, "require_dispatch_ok", lambda *_a, **_kw: None)
        assert codexrun.main(["--class", "copy", "--prompt-file", str(prompt_file)], env={}, home=str(home)) == 30
        out = capsys.readouterr().out.strip()
        assert "bytes=unavailable" in out
        assert "bytes=0" not in out
        ledger_path = home / ".local" / "state" / "safo" / "codex-runs.jsonl"
        rows = [json.loads(line) for line in ledger_path.read_text(encoding="utf-8").splitlines()]
        assert "output_bytes" in rows[1] and rows[1]["output_bytes"] is None
