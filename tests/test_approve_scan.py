# SPDX-License-Identifier: Apache-2.0
"""Approve with no key named tries every enrolled, unrevoked key that has a local handle."""

import base64
import datetime as dt
import io
import os
from pathlib import Path
from typing import Any

import pytest

from safo import cli, geminisign, hooks, keyapproval
from safo.agentsfile import AgentsFile
from safo.gemini import RefusedError
from safo.modes import approve


class Terminal(io.StringIO):
    def isatty(self) -> bool:
        return True


def _field(value: bytes) -> bytes:
    return len(value).to_bytes(4, "big") + value


class Setup:
    def __init__(self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
        tmp_path.chmod(0o700)
        self.home = tmp_path
        ssh = tmp_path / ".ssh"
        ssh.mkdir(mode=0o700)
        self.now = dt.datetime.now(dt.UTC).replace(microsecond=0)
        self.prints: dict[str, str] = {}
        lines = []
        for n in (1, 2):
            blob = _field(b"sk-ssh-ed25519@openssh.com") + _field(bytes([n]) * 32) + _field(b"ssh:test")
            enc = base64.b64encode(blob).decode()
            self.prints[f"key{n}"] = geminisign.fingerprint_of(blob)
            lines.append(
                f'# safo: key{n} require-pin\nkey{n} namespaces="{geminisign.MODEL_APPROVAL_NAMESPACE}" '
                f"sk-ssh-ed25519@openssh.com {enc} user@host\n"
            )
            (ssh / f"safo-model-approval-{n}").write_text("handle")
            (ssh / f"safo-model-approval-{n}").chmod(0o600)
            (ssh / f"safo-model-approval-{n}.pub").write_text(f"sk-ssh-ed25519@openssh.com {enc} user@host\n")
        self.signers = tmp_path / "signers"
        self.revoked = tmp_path / "revoked"
        self.signers.write_text("".join(lines))
        self.revoked.write_text("")
        monkeypatch.setattr(hooks, "MODEL_SIGNERS", self.signers)
        monkeypatch.setattr(hooks, "MODEL_REVOKED", self.revoked)
        monkeypatch.setattr(approve, "TRUST_OWNER_UID", os.getuid())
        monkeypatch.setattr(approve, "TRUST_WALK_ROOT", tmp_path)
        monkeypatch.setattr(geminisign, "read_trust_file", lambda path, uid, what: path.read_bytes())
        monkeypatch.setattr(approve, "load_agents_for", lambda *args: AgentsFile((), (), (), ()))
        monkeypatch.setattr(approve, "_terminal_available", lambda: True)
        monkeypatch.setattr(approve, "_clock", lambda: self.now)
        self.store = keyapproval.Store(tmp_path / ".local/state/safo/model-approvals", self.signers, self.revoked)
        self.challenge = self.store.challenge("model-a", "brief", self.now)
        self.calls: list[str] = []
        self.puts: list[str] = []

        def put(store: object, payload: str, sig: str) -> str:
            self.puts.append(sig)
            return "id1"

        monkeypatch.setattr(keyapproval.Store, "put", put)

    def sign_with(self, monkeypatch: pytest.MonkeyPatch, working: set[str]) -> None:
        def sign(key: str, payload: bytes, *args: object) -> str:
            self.calls.append(Path(key).name)
            if Path(key).name not in working:
                raise geminisign.WrongSecurityKey.for_label(None)
            return "signature:" + Path(key).name

        def verify(trust: object, payload: bytes, armor: str, **kwargs: object) -> geminisign.Verified:
            if self.late:
                raise RefusedError("the signing key key1 cannot approve: expired")
            name = armor.split(":", 1)[1]
            label = self.signed_as.get(name, "key" + name[-1])
            return geminisign.Verified(label, self.prints.get(label, "SHA256:other"), "sk", True, True, True)

        self.signed_as: dict[str, str] = {}
        self.late = False
        monkeypatch.setattr(geminisign, "sign", sign)
        monkeypatch.setattr(geminisign, "verify", verify)

    def run(self, extra: list[str] | None = None, env: dict[str, str] | None = None) -> tuple[int, str, str]:
        out, err = Terminal(), io.StringIO()
        code = cli.main(
            ["approve", self.challenge.id, *(extra or [])],
            env={"HOME": str(self.home), **(env or {})},
            out=out,
            err=err,
            stdin=Terminal("y\nreason\n"),
            now=self.now,
        )
        return code, out.getvalue(), err.getvalue()


def test_second_key_signs_without_key_flag(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    s = Setup(tmp_path, monkeypatch)
    s.sign_with(monkeypatch, {"safo-model-approval-2"})
    code, out, err = s.run()
    assert code == 0, out + err
    assert s.calls == ["safo-model-approval-1", "safo-model-approval-2"]
    assert s.puts == ["signature:safo-model-approval-2"]  # exactly one approval record


def test_first_success_stops_the_scan(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    s = Setup(tmp_path, monkeypatch)
    s.sign_with(monkeypatch, {"safo-model-approval-1", "safo-model-approval-2"})
    assert s.run()[0] == 0
    assert s.calls == ["safo-model-approval-1"] and len(s.puts) == 1


def test_explicit_key_is_not_replaced(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    s = Setup(tmp_path, monkeypatch)
    s.sign_with(monkeypatch, {"safo-model-approval-2"})
    first = str(tmp_path / ".ssh/safo-model-approval-1")
    for extra, env in ((["--key", first], {}), ([], {"SAFO_APPROVAL_KEY": first})):
        s.calls.clear()
        code = s.run(extra, env)[0]
        assert code != 0 and s.calls == ["safo-model-approval-1"] and not s.puts


def test_revoked_key_is_skipped_never_signed(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    s = Setup(tmp_path, monkeypatch)
    s.revoked.write_text(s.prints["key1"] + "\n")
    s.sign_with(monkeypatch, {"safo-model-approval-1", "safo-model-approval-2"})
    code, out, err = s.run()
    assert code == 0, out + err
    assert s.calls == ["safo-model-approval-2"]


def test_all_failing_names_each_and_writes_nothing(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    s = Setup(tmp_path, monkeypatch)
    s.sign_with(monkeypatch, set())
    code, out, err = s.run()
    assert code != 0 and not s.puts
    text = out + err
    assert "key1" in text and "key2" in text and "does not hold it" in text
    assert str(tmp_path / ".ssh") not in text


def test_all_revoked_is_an_error_naming_reason(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    s = Setup(tmp_path, monkeypatch)
    s.revoked.write_text("".join(p + "\n" for p in s.prints.values()))
    s.sign_with(monkeypatch, {"safo-model-approval-1"})
    code, out, err = s.run()
    assert code != 0 and not s.calls and "revoked" in out + err


def test_fifo_pub_does_not_block_and_is_named(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    s = Setup(tmp_path, monkeypatch)
    os.mkfifo(tmp_path / ".ssh/safo-model-approval-block.pub")
    s.sign_with(monkeypatch, {"safo-model-approval-2"})
    code, out, err = s.run()
    assert code == 0, out + err
    assert s.calls == ["safo-model-approval-1", "safo-model-approval-2"]


def test_oversized_pub_is_skipped(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    s = Setup(tmp_path, monkeypatch)
    big = tmp_path / ".ssh/safo-model-approval-big.pub"
    big.write_text("x" * 100_000)
    s.revoked.write_text("".join(p + "\n" for p in s.prints.values()))
    code, out, err = s.run()
    assert code != 0 and "safo-model-approval-big.pub: public handle is too large" in out + err and not s.calls


def test_symlinked_ssh_directory_is_refused(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    s = Setup(tmp_path, monkeypatch)
    real = tmp_path / "elsewhere"
    (tmp_path / ".ssh").rename(real)
    (tmp_path / ".ssh").symlink_to(real)
    s.sign_with(monkeypatch, {"safo-model-approval-1", "safo-model-approval-2"})
    code = s.run()[0]
    assert code != 0 and not s.calls and not s.puts


def test_symlinked_pub_is_skipped(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    s = Setup(tmp_path, monkeypatch)
    ssh = tmp_path / ".ssh"
    other = tmp_path / "other.pub"
    (ssh / "safo-model-approval-1.pub").rename(other)
    (ssh / "safo-model-approval-1.pub").symlink_to(other)
    s.sign_with(monkeypatch, {"safo-model-approval-1", "safo-model-approval-2"})
    code, out, err = s.run()
    assert code == 0, out + err
    assert s.calls == ["safo-model-approval-2"]


@pytest.mark.parametrize("via", ["flag", "env"])
def test_empty_explicit_key_never_scans(tmp_path: Path, monkeypatch: pytest.MonkeyPatch, via: str) -> None:
    s = Setup(tmp_path, monkeypatch)
    s.sign_with(monkeypatch, {"safo-model-approval-1", "safo-model-approval-2"})
    code, out, err = s.run(["--key", ""] if via == "flag" else [], {} if via == "flag" else {"SAFO_APPROVAL_KEY": ""})
    assert code != 0 and not s.calls and not s.puts
    assert "Set a valid signing key" in out + err


def test_planted_pub_with_unrelated_key_moves_on(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    s = Setup(tmp_path, monkeypatch)
    ssh = tmp_path / ".ssh"
    # key1's public line planted first, beside an unrelated private key that signs happily
    (ssh / "safo-model-approval-0.pub").write_text((ssh / "safo-model-approval-1.pub").read_text())
    (ssh / "safo-model-approval-0").write_text("unrelated")
    (ssh / "safo-model-approval-0").chmod(0o600)
    s.sign_with(monkeypatch, {"safo-model-approval-0", "safo-model-approval-2"})
    s.signed_as["safo-model-approval-0"] = "unrelated"
    code, out, err = s.run()
    assert code == 0, out + err
    assert s.calls == ["safo-model-approval-0", "safo-model-approval-1", "safo-model-approval-2"]
    assert s.puts == ["signature:safo-model-approval-2"]


def test_mismatched_signature_everywhere_writes_nothing(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    s = Setup(tmp_path, monkeypatch)
    s.sign_with(monkeypatch, {"safo-model-approval-1", "safo-model-approval-2"})
    s.signed_as.update({"safo-model-approval-1": "x", "safo-model-approval-2": "x"})
    code, out, err = s.run()
    assert code != 0 and not s.puts and out.count("does not match its enrolled key") + err.count("does not match") >= 2


def test_signer_expiring_during_signing_is_refused(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    s = Setup(tmp_path, monkeypatch)
    until = f"{s.now + dt.timedelta(minutes=10):%Y%m%d%H%M%S}Z"
    s.signers.write_text(s.signers.read_text().replace('namespaces="', f'valid-before="{until}",namespaces="'))
    s.sign_with(monkeypatch, {"safo-model-approval-1"})
    clock = {"t": s.now}
    monkeypatch.setattr(approve, "_clock", lambda: clock["t"])
    original: Any = geminisign.sign

    def sign_then_time_passes(*args: object) -> str:
        result: str = original(*args)
        clock["t"] = s.now + dt.timedelta(minutes=11)
        s.late = True
        return result

    monkeypatch.setattr(geminisign, "sign", sign_then_time_passes)
    code, out, err = s.run()
    assert code != 0 and not s.puts and "expired while signing" in out + err


def test_ssh_dir_swapped_after_listing_is_refused(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    s = Setup(tmp_path, monkeypatch)
    s.sign_with(monkeypatch, {"safo-model-approval-1", "safo-model-approval-2"})
    real_listdir: Any = os.listdir

    def swapping(path: object = ".") -> list[str]:
        names: list[str] = real_listdir(path)
        if isinstance(path, int):
            (tmp_path / ".ssh").rename(tmp_path / "moved")
            (tmp_path / "evil").mkdir()
            (tmp_path / ".ssh").symlink_to(tmp_path / "evil")
        return names

    monkeypatch.setattr(os, "listdir", swapping)
    code = s.run()[0]
    assert code != 0 and not s.calls and not s.puts


def test_every_matching_handle_is_tried(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    s = Setup(tmp_path, monkeypatch)
    ssh = tmp_path / ".ssh"
    # -0 matches key1 but its private file is unusable (a directory); -1 is the working handle for key1
    (ssh / "safo-model-approval-0.pub").write_text((ssh / "safo-model-approval-1.pub").read_text())
    (ssh / "safo-model-approval-0").mkdir()
    s.sign_with(monkeypatch, {"safo-model-approval-1"})
    code, out, err = s.run()
    assert code == 0, out + err
    assert s.calls == ["safo-model-approval-1"] and s.puts == ["signature:safo-model-approval-1"]


def test_public_only_handle_for_agent_key(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    s = Setup(tmp_path, monkeypatch)
    ssh = tmp_path / ".ssh"
    (ssh / "safo-model-approval-agent.pub").write_text((ssh / "safo-model-approval-1.pub").read_text())
    for n in ("safo-model-approval-1", "safo-model-approval-1.pub", "safo-model-approval-2.pub"):
        (ssh / n).unlink()
    (ssh / "safo-model-approval-2").unlink()
    s.revoked.write_text(s.prints["key2"] + "\n")
    s.sign_with(monkeypatch, {"safo-model-approval-agent.pub"})
    s.signed_as["safo-model-approval-agent.pub"] = "key1"
    code, out, err = s.run()
    assert code == 0, out + err
    assert s.calls == ["safo-model-approval-agent.pub"] and len(s.puts) == 1


def test_swapped_handle_signing_as_unenrolled_key_writes_nothing(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    s = Setup(tmp_path, monkeypatch)
    s.sign_with(monkeypatch, {"safo-model-approval-1", "safo-model-approval-2"})
    s.signed_as.update({"safo-model-approval-1": "attacker", "safo-model-approval-2": "attacker"})
    code = s.run()[0]
    assert code != 0 and not s.puts
