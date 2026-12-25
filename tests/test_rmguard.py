# SPDX-License-Identifier: Apache-2.0
"""The shared-directory deletion guard (#422): the command that did the damage, its cousins, and what stays allowed."""

from __future__ import annotations

import io
import json
import os
import stat
import sys
import threading
import time
from pathlib import Path
from typing import Any

import pytest

from safo import bounded, rmguard, trust

HOME = "/home/u"
DEV = f"{HOME}/.local/share/reach-around-dev"
AGENT = f"{DEV}/agents/422-reviewer"
LEAD = ".local/share/reach-around-lead"
PAD = "/tmp/claude-1000/-home-u-src/abc123/scratchpad"

# The exact command that deleted another session's logs and helper scripts on 2026-11-23.
DAMAGE = f"cd {DEV} && rm -rf build *.py *.log"
DAMAGE_TILDE = "rm -rf ~/.local/share/reach-around-dev/*.py ~/.local/share/reach-around-dev/*.log"

BLOCKED = [
    pytest.param(': "${SAFO_UNSET:-$(rm -rf /tmp/claude-example)}"', "/", id="parameter-substitution"),
    pytest.param(": ${A:-${B:-`rm -rf /tmp/claude-example`}}", "/", id="parameter-nested-backticks"),
    pytest.param(": ${A:-<\\\n(rm -rf /tmp/claude-example)}", "/", id="continued-process-in"),
    pytest.param(": ${A:->\\\n(rm -rf /tmp/claude-example)}", "/", id="continued-process-out"),
    pytest.param(": ${A:-$\\\n(rm -rf /tmp/claude-example)}", "/", id="continued-parameter-command"),
    pytest.param("$\\\n(rm -rf /tmp/claude-example)", "/", id="continued-command"),
    pytest.param(': "$\\\n(rm -rf /tmp/claude-example)"', "/", id="continued-double-quoted"),
    pytest.param(": $\\\n{A:-<(rm -rf /tmp/claude-example)}", "/", id="continued-brace"),
    pytest.param("r\\\nm -rf /tmp/claude-example", "/", id="continued-word"),
    pytest.param(": ${A:-<(rm -rf /tmp/claude-example)}", "/", id="parameter-process-in"),
    pytest.param(": ${A:->(rm -rf /tmp/claude-example)}", "/", id="parameter-process-out"),
    pytest.param(': ${A:-"}$(rm -rf /tmp/claude-example)"}', "/", id="parameter-quoted-brace"),
    pytest.param("git clean -fdx", f"{AGENT}/work", id="d1-git-clean-unverified-agent-folder"),
    pytest.param(DAMAGE, "/home/u", id="damage-cd-glob"),
    pytest.param("rm -rf *.py *.log", DEV, id="damage-cwd-glob"),
    pytest.param(DAMAGE_TILDE, "/home/u", id="damage-tilde-glob"),
    pytest.param(f"rm -rf {DEV}/*.py", "/", id="absolute-glob"),
    pytest.param(f"rm -f {DEV}/logs/?.log", "/", id="question-glob"),
    pytest.param(f"rm {DEV}/x[12].log", "/", id="bracket-glob"),
    pytest.param(f"rm -rf {DEV}/{{a,b}}", "/", id="brace-list"),
    pytest.param(f"find {DEV} -name '*.log' -delete", "/", id="find-delete"),
    pytest.param("find . -name '*.pyc' -delete", DEV, id="find-delete-cwd"),
    pytest.param(f"find {DEV} -type f -exec rm {{}} +", "/", id="find-exec-rm"),
    pytest.param(f"find {DEV} -execdir rm -f {{}} \\;", "/", id="find-execdir-rm"),
    pytest.param(f"rm -rf {DEV}", "/", id="parent-shared-root"),
    pytest.param(f"rm -r {DEV}/", "/", id="parent-trailing-slash"),
    pytest.param(f"rm -rf {DEV}/agents", "/", id="parent-agents-folder"),
    pytest.param(f"rm -rf {DEV}/agents/../other", "/", id="dotdot-out-of-agent"),
    pytest.param("rm -rf ~/.local/share", "/", id="ancestor-share"),
    pytest.param("rm -rf $HOME/.local/share/*-dev", "/", id="ancestor-glob-all-dev"),
    pytest.param("rm -rf ~", "/", id="ancestor-home"),
    pytest.param(f"rm -rf {HOME}/.local/share/other-dev/x", "/", id="other-dev-dir"),
    pytest.param(f"rm {DEV}/session.log", "/", id="exact-file-outside-agent"),
    pytest.param("rm -rf ..", f"{DEV}/agents", id="relative-parent"),
    pytest.param("cd agents && rm -rf ../*", DEV, id="cd-then-parent-glob"),
    pytest.param("rm -rf /tmp/claude-1000", "/", id="scratchpad-parent"),
    pytest.param("rm -rf /tmp/claude-1000/*", "/", id="scratchpad-parent-glob"),
    pytest.param(f"rm -rf {PAD}/../other", "/", id="scratchpad-dotdot"),
    pytest.param(f"rm -rf {PAD}", "/", id="scratchpad-itself"),
    pytest.param(f"rm -rf {PAD}/*", "/", id="scratchpad-glob"),
    pytest.param(f"sudo rm -rf {DEV}/*.log", "/", id="sudo-wrapper"),
    pytest.param(f"env FOO=1 nice -n 5 rm -rf {DEV}/*.log", "/", id="env-nice-wrapper"),
    pytest.param(f"/bin/rm -rf {DEV}/*.log", "/", id="absolute-rm"),
    pytest.param(f"\\rm -rf {DEV}/*.log", "/", id="backslash-rm"),
    pytest.param(f"r''m -rf {DEV}/*.log", "/", id="quoted-rm-word"),
    pytest.param(f"echo ok; true && rm -rf {DEV}/*.log", "/", id="after-separator"),
    pytest.param(f"(rm -rf {DEV}/*.log)", "/", id="subshell"),
    pytest.param(f"bash -c 'rm -rf {DEV}/*.log'", "/", id="bash-c"),
    pytest.param(f'sh -c "cd {DEV} && rm -rf *.log"', "/", id="sh-c-cd"),
    pytest.param(f"eval 'rm -rf {DEV}/*.log'", "/", id="eval"),
    pytest.param(f"echo $(rm -rf {DEV}/*.log)", "/", id="substitution"),
    pytest.param(f"echo `rm -rf {DEV}/*.log`", "/", id="backticks"),
    pytest.param(f"cat <<EOF\n$(rm -rf {DEV}/*.log)\nEOF", "/", id="heredoc-substitution"),
    pytest.param(f"ls {DEV}/*.log | xargs rm", "/", id="xargs-rm-mentions-zone"),
    pytest.param("ls | xargs rm -f", DEV, id="xargs-rm-in-zone"),
    pytest.param("unlink ~/.local/share/reach-around-dev/x.log", "/", id="unlink"),
    pytest.param(f"shred -u {DEV}/*.log", "/", id="shred-glob"),
    pytest.param(f"rm -rf {AGENT}/*.log", "/", id="glob-even-in-own-folder"),
    pytest.param(f"sudo -u root rm -rf {DEV}/*.log", "/", id="sudo-option-value"),
    pytest.param(f"timeout 5 rm -rf {DEV}/*.log", "/", id="timeout-duration"),
    pytest.param(f"flock /tmp/l rm -rf {DEV}/*.log", "/", id="flock-operand"),
    pytest.param("find . -print0 | xargs -0 -n1 rm -rf", DEV, id="xargs-options"),
    pytest.param(f"rm -rf {DEV}/*.log >/dev/null 2>&1", "/", id="redirects-dont-hide-targets"),
    # round 2 (#423 review): redirects glued to or ahead of the command word
    pytest.param(f"rm>/dev/null -rf {DEV}/*.log", "/", id="r2-redirect-glued"),
    pytest.param(f"2>&1 rm -rf {DEV}/*.log", "/", id="r2-leading-fd-redirect"),
    pytest.param(f">/dev/null rm -rf {DEV}/*.log", "/", id="r2-leading-redirect"),
    pytest.param(f"&>/dev/null rm -rf {DEV}/*.log", "/", id="r2-leading-amp-redirect"),
    pytest.param(f"FOO=1 </dev/null rm -rf {DEV}/*.log", "/", id="r2-assignment-then-redirect"),
    pytest.param(f"rm -rf {DEV}/*.log>x", "/", id="r2-redirect-glued-to-target"),
    # round 2: ANSI-C and locale quoting, unknown expansions
    pytest.param(f"$'rm' -rf {DEV}/*.log", "/", id="r2-ansi-c-command"),
    pytest.param(f"$'r\\x6d' -rf {DEV}/*.log", "/", id="r2-ansi-c-hex-command"),
    pytest.param(f'$"rm" -rf {DEV}/*.log', "/", id="r2-locale-quoted-command"),
    pytest.param(f"rm -rf $'{DEV}'", "/", id="r2-ansi-c-target"),
    pytest.param(f"rm -rf $'{DEV}'/*.log", "/", id="r2-ansi-c-target-glob"),
    pytest.param("rm -rf $+x", "/", id="r2-unrecognized-expansion"),
    # round 2: leading double slash names the same file
    pytest.param(f"rm -rf /{DEV}/*.log", "/", id="r2-double-slash-glob"),
    pytest.param(f"rm -rf //{DEV}", "/", id="r2-triple-slash-root"),
    pytest.param(f"rm -rf /{AGENT}/../../x", "/", id="r2-double-slash-dotdot"),
    # round 2: a quoted non-recursive expansion with a zone in sight, or no cwd to judge by
    pytest.param(f'for f in {DEV}/*.log; do rm "$f"; done', "/work", id="r2-loop-over-zone-glob"),
    pytest.param('cd "$X"; rm "$f"', "/work", id="r2-unknown-cwd-quoted"),
    pytest.param('rm "$f"', DEV, id="r2-cwd-in-zone-quoted"),
    # round 2: the shell's cwd is not what a naive cd tracker says
    pytest.param("cd ~/.local/share/reach-around-dev && (cd /work); rm *.log", "/", id="r2-subshell-cd"),
    pytest.param("cd ~/.local/share/reach-around-dev; cd /work & rm *.log", "/", id="r2-background-cd"),
    pytest.param("cd ~/.local/share/reach-around-dev || true; rm *.log", "/", id="r2-cd-or"),
    pytest.param("pushd ~/.local/share/reach-around-dev; pushd /work; popd; rm *.log", "/", id="r2-popd"),
    pytest.param("env -C ~/.local/share/reach-around-dev rm -rf *.log", "/", id="r2-env-C"),
    pytest.param(f"env --chdir={DEV} rm -rf *.log", "/", id="r2-env-chdir-eq"),
    pytest.param(f"env --chdir {DEV} rm -rf *.log", "/", id="r2-env-chdir"),
    pytest.param("env -S 'rm -rf *.log'", DEV, id="r2-env-S"),
    pytest.param(f"env -S'rm -rf {DEV}/*.log'", "/", id="r2-env-S-attached"),
    pytest.param(f"env --split-string='rm -rf {DEV}/*.log'", "/", id="r2-env-split-string"),
    pytest.param(f"env -S 'rm -rf' {DEV}/*.log", "/", id="r2-env-S-rest"),
    # round 2: find -exec through wrappers and unknown tools
    pytest.param(f"find {DEV} -exec env rm -rf {{}} +", "/", id="r2-find-exec-env"),
    pytest.param(f"find {DEV} -exec xargs rm {{}} \\;", "/", id="r2-find-exec-xargs"),
    pytest.param(f"find {DEV} -exec eval rm {{}} \\;", "/", id="r2-find-exec-eval"),
    pytest.param(f"find {DEV} -exec nice rm {{}} +", "/", id="r2-find-exec-nice"),
    pytest.param(f"find {DEV} -exec sudo -u root rm {{}} +", "/", id="r2-find-exec-sudo"),
    pytest.param(f"find {DEV} -exec sometool {{}} +", "/", id="r2-find-exec-unknown-tool"),
    # round 2: HOME redefined, so ~ and $HOME are unknown
    pytest.param("HOME=/x rm -rf ~/.local/share/reach-around-dev/agents/422-reviewer", "/", id="r2-home-prefix"),
    pytest.param("export HOME=/x; rm -rf $HOME/.local/share/reach-around-dev/agents/a", "/", id="r2-home-export"),
    pytest.param("HOME=/x; rm -rf ~/y", "/", id="r2-home-assign-tilde"),
    pytest.param('rm -rf "${HOME:=/x}/y"', "/", id="r2-home-default-assign"),
    pytest.param("S=~/.local/share/reach-around-dev; rm -rf $S/x", "/", id="variable-names-zone"),
    pytest.param("S=/work; for S in ~/.local/share/reach-around-dev; do rm -rf $S/x; done", "/", id="loop-retaints"),
    pytest.param("S=/work; S+=/../x; rm -rf $S", "/", id="append-taints"),
    pytest.param("S=/work rm -rf $S/y; rm -rf $S/z", "/", id="prefix-assignment-is-not-bound-yet"),
    # round 3: a delete word the gate's text search cannot see, against a zone target
    pytest.param(f"r\\\nm -rf {DEV}/*.log", "/", id="r3-backslash-newline-in-word"),
    pytest.param(f"r$'m' -rf {DEV}/*.log", "/", id="r3-ansi-c-piece"),
    pytest.param(f"r? -rf {DEV}/*.log", "/", id="r3-question-glob-command"),
    pytest.param(f"r[m] -rf {DEV}/*.log", "/", id="r3-bracket-glob-command"),
    pytest.param(f"/bin/r* -rf {DEV}/*.log", "/", id="r3-star-glob-command"),
    pytest.param(f"unli[n]k {DEV}/a.log", "/", id="r3-bracket-unlink"),
    pytest.param(f"r{{m,}} -rf {DEV}/*.log", "/", id="r3-brace-command"),
    pytest.param(f"$RM -rf {DEV}/*.log", "/", id="r3-expansion-command"),
    pytest.param(f"${{RM}} -rf {DEV}/a.log", "/", id="r3-braced-expansion-command"),
    pytest.param(f"`echo rm` -rf {DEV}/*.log", "/", id="r3-backtick-command"),
    pytest.param(f'"$RM" -rf {DEV}/*.log', "/", id="r3-quoted-expansion-command"),
    pytest.param("$RM -rf *.log", DEV, id="r3-expansion-command-cwd-in-zone"),
    # round 4 (Daybreak): D3 agent folder roots are removed by the owner in a batch
    pytest.param(f"rm -rf {AGENT}", "/", id="d3-agent-root-recursive"),
    pytest.param(f"rm -r {AGENT}/", "/", id="d3-agent-root-trailing-slash"),
    pytest.param(f"rm -rf {DEV}/agents/other-session", "/", id="d3-other-agent-root"),
    pytest.param(f"rmdir {AGENT}", "/", id="d3-agent-root-rmdir"),
    pytest.param("rm -rf ~/.local/share/reach-around-dev/agents/422-reviewer", "/", id="d3-agent-root-tilde"),
    pytest.param("rm -rf $HOME/.local/share/reach-around-dev/agents/422-reviewer", "/", id="d3-agent-root-home-var"),
    pytest.param(f"find {AGENT} -name '*.pyc' -delete", "/", id="d3-find-start-at-agent-root"),
    pytest.param("find . -delete", AGENT, id="d3-find-cwd-agent-root"),
    pytest.param("rm -rf ../../other", f"{AGENT}/work", id="d3-dotdot-out-of-agent-folder"),
    # D1: every command is evaluated when the cwd is inside a zone; other destructive programs
    pytest.param("git clean -fdx", DEV, id="d1-git-clean-cwd-zone"),
    pytest.param("git clean -fdx", f"{DEV}/repo", id="d1-git-clean-cwd-zone-subdir"),
    pytest.param(f"git -C {DEV} clean -fd", "/", id="d1-git-clean-dash-C"),
    pytest.param(f"git clean -fdx -- {DEV}/x", "/", id="d1-git-clean-pathspec"),
    pytest.param(f"truncate -s 0 {DEV}/a.log", "/", id="d1-truncate"),
    pytest.param("truncate -s0 *.log", DEV, id="d1-truncate-glob-cwd"),
    pytest.param(f"rsync -a --delete /work/src/ {DEV}/dest/", "/", id="d1-rsync-delete"),
    pytest.param(f"rsync --remove-source-files {DEV}/a.log /work/", "/", id="d1-rsync-remove-source"),
    pytest.param(f"tar --remove-files -cf /work/x.tar -C {DEV} .", "/", id="d1-tar-remove-files-C"),
    pytest.param("tar --remove-files -cf /work/x.tar .", DEV, id="d1-tar-remove-files-cwd"),
    pytest.param(f"mv {DEV}/a.log /work/", "/", id="d1-mv-source-in-zone"),
    pytest.param(f"mv /work/x {DEV}/a.log", "/", id="d1-mv-onto-zone"),
    pytest.param(f"mv -t {DEV} /work/x", "/", id="d1-mv-target-dir"),
    pytest.param(f"cp /dev/null {DEV}/a.log", "/", id="d1-cp-dev-null"),
    pytest.param(f"dd if=/dev/null of={DEV}/a.log", "/", id="d1-dd-of"),
    # D2: GNU find global options before the start path
    pytest.param(f"find -H {DEV} -delete", "/work", id="d2-find-H"),
    pytest.param(f"find -L {DEV} -delete", "/work", id="d2-find-L"),
    pytest.param(f"find -P {DEV} -delete", "/work", id="d2-find-P"),
    pytest.param(f"find -O3 {DEV} -delete", "/work", id="d2-find-O3"),
    pytest.param(f"find -D tree {DEV} -delete", "/work", id="d2-find-D-tree"),
    pytest.param(f"find -H -L -P -O2 -D opt,exec {DEV} -name x -delete", "/work", id="d2-find-all-options"),
    pytest.param("find -H -delete", DEV, id="d2-find-option-then-default-start"),
    pytest.param("find -files0-from /work/list -delete", "/work", id="d2-find-files0-from"),
    pytest.param(f"find -H {DEV} -exec rm {{}} +", "/work", id="d2-find-H-exec"),
    # A1: arithmetic bodies are scanned for substitutions
    pytest.param(f"echo $(( $(rm -rf {DEV}/*.log) + 1 ))", "/", id="a1-arith-substitution"),
    pytest.param(f"echo $(( `rm -rf {DEV}/*.log` ))", "/", id="a1-arith-backtick"),
    pytest.param(f"echo $(( 1 + $(( $(rm -rf {DEV}/*.log) )) ))", "/", id="a1-arith-nested"),
    # A2: evaluated, so a syntax error is a deny
    pytest.param(f'ls {DEV}/*.log "unterminated', "/", id="a2-zone-syntax-error"),
    pytest.param("echo $'unterminated", "/", id="a2-ansi-unterminated"),
    pytest.param('echo "x $HOME', "/", id="a2-suspect-unterminated"),
    # A3: HOME changed by means the first scan missed
    pytest.param('export H""OME=/x; rm -rf ~/y', "/", id="a3-home-quoted-name"),
    pytest.param("export H\\OME=/x; rm -rf ~/y", "/", id="a3-home-backslash-name"),
    pytest.param("read HOME <<< /x; rm -rf ~/y", "/", id="a3-home-read"),
    pytest.param("declare HOME=/x; rm -rf ~/y", "/", id="a3-home-declare"),
    pytest.param("printf -v HOME %s /x; rm -rf ~/y", "/", id="a3-home-printf-v"),
    pytest.param("source ./env.sh; rm -rf ~/y/z", "/", id="a3-home-source"),
    pytest.param("eval 'x=1'; rm -rf ~/y", "/", id="a3-home-eval"),
    pytest.param("bash -c 'HOME=/x rm -rf ~/y'", "/", id="a3-home-nested"),
    # A4: a variable assigned conditionally, in a pipe, a subshell, the background or eval is unknown afterwards
    pytest.param("S=~/.local/share/reach-around-dev; false && S=/work; rm -rf $S/y", "/", id="a4-and-assignment"),
    pytest.param("S=~/.local/share/reach-around-dev; false || S=/work; rm -rf $S/y", "/", id="a4-or-assignment"),
    pytest.param("S=~/.local/share/reach-around-dev; S=/work | cat; rm -rf $S/y", "/", id="a4-pipe-assignment"),
    pytest.param("S=~/.local/share/reach-around-dev; (S=/work); rm -rf $S/y", "/", id="a4-subshell-assignment"),
    pytest.param("S=~/.local/share/reach-around-dev; S=/work & rm -rf $S/y", "/", id="a4-background-assignment"),
    pytest.param("S=~/.local/share/reach-around-dev; eval 'S=/work'; rm -rf $S/y", "/", id="a4-eval-assignment"),
    pytest.param(
        "f() { S=/work; }; S=~/.local/share/reach-around-dev; f; rm -rf $S/y", "/", id="a4-function-assignment"
    ),
    pytest.param('bash -c "rm -rf $D/*.log"', "/", id="a2-bash-c-with-unknown-piece-and-delete"),
    pytest.param('bash -c "$CMD"', DEV, id="a2-bash-c-whole-body-unknown"),
    # fail closed: it cannot tell where these point
    pytest.param('rm -rf "$SOMEDIR"', "/", id="unknown-expansion-recursive"),
    pytest.param("rm -f $SOMEFILE", "/", id="unknown-expansion-unquoted"),
    pytest.param('cd "$X" && rm -rf *.log', "/", id="cd-unknown-glob"),
    pytest.param(f"rm -rf {DEV}/*.log 'unterminated", "/", id="unterminated-quote"),
    pytest.param(f'bash -c "bash -c \\"bash -c \'bash -c \\\\\\"rm -rf {DEV}/*.log\\\\\\"\'\\""', "/", id="deep"),
]

ALLOWED = [
    pytest.param('echo "${VAR:-default}"', "/", id="parameter-default"),
    pytest.param(": '<\\\n(rm -rf /tmp/claude-example)'", "/", id="continued-literal"),
    pytest.param(": ${A:-'<(rm -rf /tmp/claude-example)'}", "/", id="parameter-process-single-quoted"),
    pytest.param(': ${A:-">(rm -rf /tmp/claude-example)"}', "/", id="parameter-process-double-quoted"),
    pytest.param(': "${A:-<(rm -rf /tmp/claude-example)}"', "/", id="parameter-process-outer-quoted"),
    pytest.param(": ${A:-'$(rm -rf /tmp/claude-example)'}", "/", id="parameter-literal"),
    pytest.param(r': "${A:-\$(rm -rf /tmp/claude-example)}"', "/", id="parameter-escaped"),
    pytest.param(f"rm -rf {AGENT}/venv", "/", id="own-subfolder-exact"),
    pytest.param(f"rm {AGENT}/old.log {AGENT}/old.py", "/", id="own-files-exact"),
    pytest.param("rm -rf venv", AGENT, id="relative-exact-in-own-folder"),
    pytest.param("cd ~/.local/share/reach-around-dev/agents/422-reviewer && rm -rf repo", "/", id="cd-then-exact"),
    pytest.param(f"find {AGENT}/work -name '*.pyc' -delete", "/", id="find-delete-in-own-folder"),
    pytest.param("find . -name '*.pyc' -delete", f"{AGENT}/work", id="find-delete-cwd-own-folder"),
    pytest.param(f"rm -rf {PAD}/work", "/", id="scratchpad-exact"),
    pytest.param(f"ls {AGENT}/work | xargs rm", f"{AGENT}/work", id="xargs-in-own-folder"),
    pytest.param("rm -rf build dist *.egg-info", "/work/repo", id="outside-glob"),
    pytest.param("rm -rf ~/src/project/node_modules", "/", id="outside-exact"),
    pytest.param("rm -f /tmp/safo-test.log", "/", id="tmp-file-outside-claude"),
    pytest.param('rm -f "$f"', "/work", id="quoted-nonrecursive-expansion"),
    pytest.param("find /var/log -name '*.old' -print", "/", id="find-without-delete"),
    pytest.param(f"find {DEV} -name '*.log'", "/", id="find-read-only-in-zone"),
    pytest.param(f"ls {DEV}/*.log", "/", id="ls-glob-in-zone"),
    pytest.param(f"echo rm -rf {DEV}/*.log", "/", id="echo-is-data"),
    pytest.param(f"git commit -m 'rm -rf {DEV}/*.log is blocked'", "/", id="commit-message-is-data"),
    pytest.param(f"cat <<'EOF'\nrm -rf {DEV}/*.log\nEOF", "/", id="quoted-heredoc-is-data"),
    pytest.param(f"echo hi # rm -rf {DEV}/*.log", "/", id="comment-is-data"),
    pytest.param('git commit -m "it\'s fine"', "/", id="apostrophe-in-double-quotes"),
    pytest.param("echo 'unterminated", "/work", id="unterminated-no-delete-word"),
    pytest.param("ls", "/", id="plain"),
    pytest.param('bash -c "$CMD"', "/work", id="a2-bash-c-whole-body-unknown-outside-zone"),
    pytest.param(
        'timeout 4 bash -c "echo > /dev/tcp/$h/$p"', "/work", id="d1-bash-c-with-unknown-pieces-and-no-delete"
    ),
    # round 4: what stays allowed
    pytest.param(f"rm -rf {AGENT}/sub/dir", "/", id="d3-recursive-subdir-below-agent-root"),
    pytest.param(f"rm {AGENT}/f.log", "/", id="d3-file-below-agent-root"),
    pytest.param("git clean -n", DEV, id="d1-git-clean-dry-run"),
    pytest.param("git clean -fdx", "/work/repo", id="d1-git-clean-outside"),
    pytest.param("git status", DEV, id="d1-evaluated-and-harmless"),
    pytest.param(f"echo hi >> {DEV}/a.log", "/", id="d1-append-is-not-truncation"),
    pytest.param(f"echo x > {AGENT}/out.log", "/", id="d1-redirect-into-agent-folder"),
    pytest.param("echo x > /work/o 2>/dev/null", "/", id="d1-redirect-outside"),
    pytest.param(f"truncate -s 0 {AGENT}/a.log", "/", id="d1-truncate-in-agent-folder"),
    pytest.param(f"mv /work/x {AGENT}/y", "/", id="d1-mv-into-agent-folder"),
    pytest.param(f"cp /dev/null {AGENT}/a.log", "/", id="d1-cp-dev-null-agent-folder"),
    pytest.param(f"cp /work/a {DEV}/b", "/", id="d1-cp-is-not-judged"),
    pytest.param("rsync -a /work/a/ /work/b/", "/", id="d1-rsync-no-delete"),
    pytest.param("find -H . -delete", "/work", id="d2-find-H-outside"),
    pytest.param(f"find -H {AGENT}/work -name x -delete", "/work", id="d2-find-H-agent-folder"),
    pytest.param(f"find -D tree {AGENT}/work -delete", "/work", id="d2-find-D-agent-folder"),
    pytest.param("S=/work/x; rm -rf $S/y", "/", id="a4-unconditional-assignment-binds"),
    pytest.param("S=/work/x\nrm -rf $S/y", "/", id="a4-newline-assignment-binds"),
    pytest.param(f'cd {DEV}; echo "$(( $(cat t) / 1000 ))C"', "/", id="r3-arithmetic-is-not-a-command"),
    pytest.param(f"$VENV/bin/python {AGENT}/t.py", "/", id="r3-unknown-command-in-agent-folder"),
    pytest.param("$VENV/bin/python -m pytest tests", "/work", id="r3-unknown-command-outside-zone"),
    # the glob offset counts characters, not the pieces a `~` or `$HOME` expands into
    pytest.param("rm -rf ~/.local/share/other/prof.*", "/", id="glob-offset-after-tilde"),
    pytest.param('S=/work/x; rm -f "$S"/a*.o $S/b.o', "/", id="glob-offset-after-variable"),
    pytest.param("S=/tmp/claude-1000/p/s/scratchpad; rm -f $S/one $S/two/three", "/", id="variable-names-scratchpad"),
    # round 2: these must stay allowed
    pytest.param("rm -rf venv >/dev/null 2>&1", AGENT, id="r2-redirect-after-exact"),
    pytest.param(f"2>/dev/null rm -rf {AGENT}/x", "/", id="r2-redirect-ahead-exact"),
    pytest.param(f"rm -rf $'{AGENT}/x'", "/", id="r2-ansi-c-exact-agent"),
    pytest.param(f"find {DEV} -exec ls -l {{}} \\;", "/", id="r2-find-exec-readonly"),
    pytest.param(f"find {DEV} -exec env grep -l x {{}} +", "/", id="r2-find-exec-env-readonly"),
    pytest.param(f"(cd {DEV}); rm -rf build", "/work/repo", id="r2-subshell-cd-restores"),
    pytest.param("env -C /work/repo rm -rf build", "/", id="r2-env-C-outside"),
    pytest.param("env -S 'rm -rf build'", "/work/repo", id="r2-env-S-outside"),
    pytest.param('for f in a b; do rm "$f"; done', "/work/repo", id="r2-loop-outside-zone"),
    # the narrowing: no delete word means no parsing at all, so an odd command is never in the way
    pytest.param("$RM -rf x", "/", id="r2-no-delete-word-expansion-command"),
    pytest.param('git commit -m "it\'s the HOME dir"; HOME=/x ls', "/", id="r2-no-delete-word-home"),
]


@pytest.mark.parametrize(("command", "cwd"), BLOCKED)
def test_blocked(command: str, cwd: str) -> None:
    assert rmguard.check(command, HOME, cwd) is not None, command


@pytest.mark.parametrize(("command", "cwd"), ALLOWED)
def test_allowed(command: str, cwd: str, monkeypatch: pytest.MonkeyPatch) -> None:
    for name in list(os.environ):
        if name.startswith(("GIT_", "LD_")) or name in {"EDITOR", "VISUAL", "PAGER", "SSH_ASKPASS"}:
            monkeypatch.delenv(name, raising=False)
    monkeypatch.delenv("XDG_CONFIG_HOME", raising=False)
    monkeypatch.setenv("HOME", HOME)
    monkeypatch.setenv("PATH", "/usr/bin:/bin")
    monkeypatch.setattr(rmguard, "SYSTEM_GITCONFIG", "/nonexistent-etc-gitconfig")
    assert rmguard.check(command, HOME, cwd) is None, command


@pytest.mark.parametrize("prefix", ["$", "<", ">", ": $((1 + $"])
def test_continued_opener_queues_command(prefix: str) -> None:
    suffix = "))" if prefix.startswith(":") else ""
    scanner = rmguard.Scanner(prefix + "\\\n\\\n(echo inner)" + suffix, HOME)
    scanner.run()
    assert scanner.nested == ["echo inner"]


def test_continuation_literals_keep_their_contents() -> None:
    scanner = rmguard.Scanner("echo '<\\\n(literal)' \"a\\\\\nb\"", HOME)
    assert [word.text for word in scanner.run()[0].words] == ["echo", "<\\\n(literal)", "a\\\nb"]
    assert scanner.nested == []


def test_parameter_queues_commands_in_order_without_recursing() -> None:
    body = r"\}$(echo first)${B:-`echo second`}$((1 + $(echo 2)))"
    scanner = rmguard.Scanner(': "' + "${A:-" * 1500 + body + "}" * 1500 + '"', HOME)
    scanner.run()
    assert scanner.nested == ["echo first", "echo second", "echo 2"]


def test_the_tables_are_not_empty() -> None:
    # collect loosely, assert strictly: a parametrization typo cannot make the guard tests pass by collecting nothing
    assert len(BLOCKED) > 140
    assert len(ALLOWED) > 20


def event(command: str, cwd: str = "/", tool: str = "Bash") -> str:
    return json.dumps({"tool_name": tool, "cwd": cwd, "tool_input": {"command": command}})


def run_hook(raw: str, capsys: pytest.CaptureFixture[str], argv: list[str] | None = None, home: str = HOME) -> str:
    """The deny reason the hook printed, or "" when it allowed."""
    assert rmguard.main(argv or [], io.StringIO(raw), home) == 0
    out = capsys.readouterr().out
    if not out:
        return ""
    parsed: dict[str, Any] = json.loads(out)
    assert parsed["hookSpecificOutput"]["permissionDecision"] == "deny"
    return str(parsed["hookSpecificOutput"]["permissionDecisionReason"])


def test_raw_stdin_stops_at_first_excess_byte(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str], tmp_path: Path
) -> None:
    path = tmp_path / "event"
    path.write_bytes(b" " * (bounded.MAX_BYTES + 100) + b"{}")
    with path.open() as stream:
        monkeypatch.setattr(sys, "stdin", stream)
        assert rmguard.main([], home=str(tmp_path)) == 0
        assert stream.tell() == bounded.MAX_BYTES + 1
    answer = json.loads(capsys.readouterr().out)["hookSpecificOutput"]
    assert answer["permissionDecision"] == "deny"
    assert "too large" in answer["permissionDecisionReason"]


def test_hook_event_limit_counts_utf8_bytes(capsys: pytest.CaptureFixture[str]) -> None:
    raw = json.dumps({"text": "é"}, ensure_ascii=False)
    raw += " " * (bounded.MAX_BYTES - len(raw.encode("utf-8")))
    assert run_hook(raw, capsys) == ""
    assert "too large" in run_hook(raw + " ", capsys)


def test_stalled_stdin_denied(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str], tmp_path: Path
) -> None:
    reader, writer = os.pipe()
    with os.fdopen(reader) as stream, os.fdopen(writer, "wb", buffering=0) as sender:
        sender.write(b"{")
        monkeypatch.setattr(sys, "stdin", stream)
        monkeypatch.setattr(rmguard, "TIMEOUT_SECONDS", 0.05)
        # Release the reader even if the hook loses its deadline.
        fallback = threading.Timer(2, sender.close)
        fallback.start()
        try:
            assert rmguard.main([], home=str(tmp_path)) == 0
        finally:
            fallback.cancel()
            fallback.join(timeout=2)
    answer = json.loads(capsys.readouterr().out)["hookSpecificOutput"]
    assert answer["permissionDecision"] == "deny"
    assert "timed out" in answer["permissionDecisionReason"]


def test_oversized_delete_after_benign_prefix_is_denied(capsys: pytest.CaptureFixture[str]) -> None:
    prefix = "echo " + "x" * 65_536
    command = f"{prefix}; rm -rf {DEV}/logs"
    assert rmguard.check(command, HOME, "/work") is not None
    assert "too large" in run_hook(event(command, "/work"), capsys)


def test_hook_denies_the_damage_command_with_a_message_that_says_what_to_do(capsys: pytest.CaptureFixture[str]) -> None:
    reason = run_hook(event(DAMAGE, "/home/u"), capsys)
    assert "per-agent folder" in reason
    assert "agents/<issue>-<role>" in reason
    assert "EXACT path" in reason
    assert "owner" in reason and "batch" in reason
    assert "\u2014" not in reason  # no em dash


def test_hook_allows_the_own_folder_command(capsys: pytest.CaptureFixture[str]) -> None:
    assert run_hook(event(f"rm -rf {AGENT}/venv"), capsys) == ""


def test_hook_ignores_other_tools_and_missing_commands(capsys: pytest.CaptureFixture[str]) -> None:
    assert run_hook(event(DAMAGE, tool="Write"), capsys) == ""
    assert run_hook(json.dumps({"tool_name": "Bash", "tool_input": {}}), capsys) == ""


@pytest.mark.parametrize("raw", ["rm -rf /x {", "not json rm", "[1, 2] unlink", "\x00 find . -delete"])
def test_hook_fails_closed_on_an_unreadable_event_with_a_delete_word(
    raw: str, capsys: pytest.CaptureFixture[str]
) -> None:
    assert "could not be read" in run_hook(raw, capsys)


@pytest.mark.parametrize("raw", ["", "not json", "[1, 2]", "\x00"])
def test_hook_allows_an_unreadable_event_without_a_delete_word(
    raw: str, capsys: pytest.CaptureFixture[str], tmp_path: Path
) -> None:
    assert run_hook(raw, capsys, home=str(tmp_path)) == ""
    assert "unreadable" in (tmp_path / LEAD / "rmguard-error.log").read_text()


def test_hook_fails_closed_on_an_internal_error_with_a_delete_word(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    def boom(*_: object) -> None:
        raise RuntimeError("bug")

    monkeypatch.setattr(rmguard, "check", boom)
    assert "internal error" in run_hook(event("rm -rf x"), capsys)


def test_hook_allows_and_logs_a_crash_when_there_is_no_delete_word(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str], tmp_path: Path
) -> None:
    def boom(*_: object) -> None:
        raise RuntimeError("bug")

    monkeypatch.setattr(rmguard, "has_delete_word", boom)
    assert run_hook(event("ls -l"), capsys, home=str(tmp_path)) == ""
    assert "internal error" in (tmp_path / LEAD / "rmguard-error.log").read_text()
    # the same crash on a command that names a delete word (by plain substring) still blocks
    assert "internal error" in run_hook(event("rm -rf x"), capsys, home=str(tmp_path))


def test_hook_blocks_on_a_timeout_with_a_delete_word_and_never_parses_without_one(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    def slow(*_: object) -> None:
        time.sleep(5)

    monkeypatch.setattr(rmguard, "check", slow)
    monkeypatch.setattr(rmguard, "TIMEOUT_SECONDS", 0.05)
    assert "internal error" in run_hook(event("rm -rf x"), capsys)
    assert run_hook(event("echo hi", "/work"), capsys) == ""  # check() is not even called


def test_a_crash_on_an_evaluated_command_blocks_even_without_a_delete_word(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    def boom(*_: object) -> None:
        raise RuntimeError("bug")

    monkeypatch.setattr(rmguard, "check", boom)
    assert "internal error" in run_hook(event("echo $HOME"), capsys)
    assert run_hook(event("echo hi", "/work"), capsys) == ""  # never evaluated, so nothing to crash


def test_a_timeout_on_an_evaluated_command_blocks_even_without_a_delete_word(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    def slow(*_: object) -> None:
        time.sleep(5)

    monkeypatch.setattr(rmguard, "check", slow)
    monkeypatch.setattr(rmguard, "TIMEOUT_SECONDS", 0.05)
    assert "internal error" in run_hook(event("ls *.log"), capsys)


def test_no_delete_word_returns_before_any_parsing(monkeypatch: pytest.MonkeyPatch) -> None:
    def boom(*_: object) -> None:
        raise AssertionError("parsed")

    monkeypatch.setattr(rmguard.Scanner, "run", boom)
    for command in ("ls -l", "git status", "echo 'unterminated", "echo hi", "find . -name x -print"):
        assert rmguard.check(command, HOME, "/work") is None, command


@pytest.mark.parametrize(
    ("command", "expected"),
    [
        ("rm -rf x", True),
        ("r''m x", True),
        ("\\rm x", True),
        ("sudo unlink x", True),
        ("find . -delete", True),
        ("find . -exec ls {} +", True),
        ("xargs shred", True),
        ("r? x", True),
        ("r[m] x", True),
        ("/bin/r* x", True),
        ("$RM x", True),
        ("r\\\nm x", True),
        ("ls ~/.local/share/reach-around-dev/a", True),
        ("ls /tmp/claude-1000/x", True),
        ("find . -name x", False),
        ("gh pr merge 3 --squash --delete-branch", True),  # a long delete option opens the gate (the check allows it)
        ("git push --delete origin x", True),
        ("ls ; echo format", False),
        ("echo firmware", False),
        ("git status", False),
    ],
)
def test_the_delete_word_gate(command: str, expected: bool) -> None:
    assert rmguard.has_delete_word(command) is expected


def read_log(home: Path, name: str) -> list[str]:
    return (home / LEAD / name).read_text().splitlines()


def test_warn_mode_never_blocks_and_logs_one_redacted_line(capsys: pytest.CaptureFixture[str], tmp_path: Path) -> None:
    home = str(tmp_path)
    dev = f"{home}/.local/share/reach-around-dev"
    fake_token = "ghp_" + "ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789"
    command = f"TOKEN=abc123secret rm -rf {dev}/*.log {fake_token} --password=hunter2"
    assert run_hook(event(command), capsys, ["--mode", "warn"], home) == ""
    (line,) = read_log(tmp_path, "rmguard-warn.log")
    stamp, mode, reason, shown = line.split("\t", 3)
    assert stamp.endswith("Z") and mode == "warn" and "glob" in reason
    assert home not in shown and "~/.local/share/reach-around-dev" in shown
    for secret in ("abc123secret", "ghp_ABCDEF", "hunter2"):
        assert secret not in line
    assert (tmp_path / LEAD / "rmguard-warn.log").stat().st_mode & 0o777 == 0o600
    assert (tmp_path / LEAD).stat().st_mode & 0o777 == 0o700


def test_warn_mode_equals_form_and_allowed_commands_leave_no_line(
    capsys: pytest.CaptureFixture[str], tmp_path: Path
) -> None:
    home = str(tmp_path)
    assert run_hook(event(f"rm -rf {home}/.local/share/x-dev/*.py"), capsys, ["--mode=warn"], home) == ""
    assert run_hook(event("ls"), capsys, ["--mode=warn"], home) == ""
    assert len(read_log(tmp_path, "rmguard-warn.log")) == 1


@pytest.mark.parametrize(
    "argv", [[], ["--mode", "enforce"], ["--mode=enforce"], ["--mode", "wran"], ["--mode"], ["warn"]]
)
def test_enforce_is_the_default_and_a_bad_mode_is_enforce(
    argv: list[str], capsys: pytest.CaptureFixture[str], tmp_path: Path
) -> None:
    home = str(tmp_path)
    command = f"cd {home}/.local/share/reach-around-dev && rm -rf build *.py *.log"
    assert "per-agent folder" in run_hook(event(command, home), capsys, argv, home)
    assert not (tmp_path / LEAD / "rmguard-warn.log").exists()


def test_the_mode_is_not_read_from_the_environment(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    monkeypatch.setenv("SAFO_RMGUARD_MODE", "warn")
    assert "per-agent folder" in run_hook(event(DAMAGE, "/home/u"), capsys)


def test_warn_mode_does_not_block_a_crash_either(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str], tmp_path: Path
) -> None:
    def boom(*_: object) -> None:
        raise RuntimeError("bug")

    monkeypatch.setattr(rmguard, "check", boom)
    assert run_hook(event("rm -rf x"), capsys, ["--mode", "warn"], str(tmp_path)) == ""
    assert "internal error" in read_log(tmp_path, "rmguard-warn.log")[0]


def test_redact() -> None:
    out = rmguard.redact(
        "tool -H 'Authorization: Bearer abcdefgh12345' https://u:pw@h/x A_B=secret1 sk-"
        + "a" * 30
        + " /home/u/x\nnext",
        "/home/u",
    )
    for gone in ("abcdefgh12345", "u:pw", "secret1", "a" * 30, "/home/u"):
        assert gone not in out
    assert "~/x" in out
    assert "\n" not in out


def test_the_guard_bites_a_negative_control() -> None:
    # the same command moved outside every zone passes, so the rule is about the zone, not about `rm`
    assert rmguard.check("rm -rf *.py *.log", HOME, "/work/repo") is None
    assert rmguard.check("rm -rf *.py *.log", HOME, DEV) is not None


@pytest.mark.parametrize("driver", ["smudge", "process", "clean"])
@pytest.mark.parametrize("action", ["clone /repo", "checkout topic", "worktree add other"])
def test_git_filter_program(driver: str, action: str) -> None:
    assert rmguard.check(f"git {action}", HOME, "/work") is None
    command = f"git -c filter.demo.{driver}='rm -rf {DEV}/logs' {action}"
    assert rmguard.check(command, HOME, "/work") is not None


@pytest.mark.parametrize("key", ["filter.x.clean", "core.fsmonitor"])
def test_git_attached_program_outside_zone(key: str) -> None:
    assert rmguard.check("git -ccolor.ui=false status", HOME, "/work/repo") is None
    command = f"git -c{key}='rm -rf {DEV}/logs' status"
    assert rmguard.check(command, HOME, "/work/repo") is not None


@pytest.mark.parametrize("separator", ["=", " "])
def test_git_config_env_program_outside_zone(separator: str) -> None:
    command = f"git --config-env{separator}filter.x.clean=PROGRAM status"
    assert rmguard.check(command, HOME, "/work/repo") is not None
    assert rmguard.check(f"PROGRAM=true {command}", HOME, "/work/repo") is not None
    assert rmguard.check(f"git --config-env{separator}user.name=NAME status", HOME, "/work/repo") is None


def _clean_git_env(monkeypatch: pytest.MonkeyPatch, home: str) -> None:
    """Align HOME, PATH, and git environment for clean-repository allow tests."""
    for name in list(os.environ):
        if name.startswith(("GIT_", "LD_")) or name in {"EDITOR", "VISUAL", "PAGER", "SSH_ASKPASS"}:
            monkeypatch.delenv(name, raising=False)
    monkeypatch.delenv("XDG_CONFIG_HOME", raising=False)
    monkeypatch.setenv("HOME", home)
    monkeypatch.setenv("PATH", "/usr/bin:/bin")
    monkeypatch.setattr(rmguard, "SYSTEM_GITCONFIG", "/nonexistent-etc-gitconfig")


def test_worktree_add_cannot_reset_branch(monkeypatch: pytest.MonkeyPatch) -> None:
    _clean_git_env(monkeypatch, HOME)
    command = f"git -C {DEV} worktree add {{flag}} topic agents/new origin/main"
    assert rmguard.check(command.format(flag="-b"), HOME, DEV) is None
    assert rmguard.check(command.format(flag="-B"), HOME, DEV) is not None


@pytest.mark.parametrize(
    "command",
    [
        f"git worktree add {AGENT}",
        f"git -C {DEV}/repo worktree add -b topic/test {AGENT} HEAD",
        "git worktree add agents/new",
        f"git -C /repo worktree add -b feature {AGENT} main",
    ],
)
def test_worktree_add_agent(command: str, monkeypatch: pytest.MonkeyPatch) -> None:
    _clean_git_env(monkeypatch, HOME)
    assert rmguard.check(command, HOME, DEV) is None


@pytest.mark.parametrize(
    "args",
    [
        f"remove {AGENT}",
        f"remove --force {AGENT}",
        "prune",
        f"add --force {AGENT}",
        f"add {AGENT} -f",
        f"add -b topic {AGENT} --force",
        f"add -B --force {AGENT}",
        f"add {DEV}/agents",
        f"add {DEV}/logs",
        f"add {AGENT}/nested",
        f"add {AGENT}/../other",
        f"add {AGENT}/../../logs",
        "add /outside",
        f"add {DEV}/agents/*",
        f"add {DEV}/agents/$UNKNOWN",
        f"add {AGENT} HEAD extra",
        f"add {AGENT} && rm -rf {AGENT}",
    ],
)
def test_worktree_protected(args: str) -> None:
    for repo in (DEV, "/repo"):
        assert rmguard.check(f"git -C {repo} worktree {args}", HOME, AGENT) is not None


def test_worktree_add_checks_prior_writes_and_git_environment(tree: Tree) -> None:
    add = f"git worktree add {AGENT}"
    for prefix in (f"ln -s /outside {DEV}/agents && ", f"{add} && ", "GIT_WORK_TREE=/repo "):
        assert rmguard.check(prefix + add, HOME, DEV) is not None
    assert rmguard.check("git worktree list", tree.home, str(tree.root / "sub")) is None


def test_worktree_add_requires_new_unlinked_destination(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    home = tmp_path.resolve()
    _clean_git_env(monkeypatch, str(home))
    dev = home / ".local/share/test-dev"
    agents = dev / "agents"
    agents.mkdir(parents=True)
    dest = agents / "new"
    command = f"git worktree add {dest}"

    def denied() -> bool:
        return rmguard.check(command, str(home), str(dev)) is not None

    assert not denied()
    dest.mkdir()
    assert denied()
    assert rmguard.check(f"git worktree add --force {dest}", str(home), str(dev)) is not None
    dest.rmdir()
    dest.symlink_to(home / "missing")
    assert denied()
    dest.unlink()
    agents.rmdir()
    agents.symlink_to(home)
    assert denied()


def test_worktree_outside_zone_checks_operands_and_symlinks(tmp_path: Path) -> None:
    dev = tmp_path / ".local/share/test-dev"
    victim = dev / "agents/victim"
    victim.mkdir(parents=True)
    repo = tmp_path / "repo"
    repo.mkdir()
    link = repo / "wt-link"
    link.symlink_to(victim)
    home = str(tmp_path)
    cwd = str(repo)

    assert rmguard.check(f"git worktree remove {victim}", home, cwd) is not None
    assert rmguard.check(f"git worktree move {victim} {repo}/moved", home, cwd) is not None
    assert rmguard.check(f"git worktree remove {link}", home, cwd) is not None
    assert rmguard.check("git worktree remove wt-link", home, cwd) is not None
    assert rmguard.check("git worktree remove wt-link/../victim", home, cwd) is not None
    assert rmguard.check("git worktree remove wt-link/../other", home, cwd) is not None
    assert rmguard.check(f"git worktree remove {link}/../victim", home, cwd) is not None
    assert rmguard.check(f"git -C {repo} worktree remove {link}", home, "/work") is not None
    assert rmguard.check(f"git -C {repo} worktree remove wt-link/../victim", home, "/work") is not None
    assert rmguard.check(f"git worktree add {repo}/outside-wt", home, cwd) is None


# Git operations scoped to one agent worktree can run at its root.
AGENT_ROOT_GIT_ALLOWED = [
    "git merge origin/main",
    "git rebase origin/main",
    "git rebase -i origin/main",
    "git switch -c feat/x",
    "git checkout -b feat/x",
    "git checkout main",
    "git restore foo.py",
    "git restore --source=HEAD~1 -- foo.py",
    "git restore .",
    "git stash",
    "git stash push -m wip",
    "git stash pop",
    "git pull",
    "git pull --rebase origin main",
    "git reset --soft HEAD~1",
    "git reset HEAD foo.py",
    "git reset --hard origin/main",
    "git -C . merge origin/main",
]
AGENT_ROOT_GIT_BLOCKED = [
    f"git worktree remove {AGENT}",
    "git worktree remove .",
    f"git worktree remove --force {DEV}/agents/other",
    "git worktree prune",
    "git rebase -x 'rm -rf .' origin/main",
    "git rebase -x true origin/main",
    "git rebase -ix true origin/main",
    "git rebase --exec='rm -rf .' origin/main",
    "git rebase --exec true origin/main",
    "git rebase --exe=true origin/main",
    "git rebase --ex true origin/main",
    "git -C .. checkout main",
    f"git -C {DEV}/agents/other checkout main",
    f"git -C {AGENT}/.. checkout main",
    f"GIT_WORK_TREE={DEV} git checkout main",
    f"GIT_DIR={DEV}/.git git checkout main",
    "GIT_CONFIG_COUNT=1 GIT_CONFIG_KEY_0=core.worktree GIT_CONFIG_VALUE_0=.. git checkout main",
    "git -c core.worktree=.. checkout main",
    "git -c alias.checkout='!rm -rf .' checkout main",
    "git --work-tree=.. checkout main",
    "git --git-dir=../.git checkout main",
    "git --exec-path=/x checkout main",
    "GIT_SEQUENCE_EDITOR='rm -rf .' git rebase -i origin/main",
    "git clean -fd",
    "git clean -fdx",
    "git checkout -- ../other",
    "git checkout -- ..",
    "git checkout ../other",
    f"git checkout -- {DEV}/agents/other",
    "git restore ../other",
    "git restore --source=../x foo.py",
    "git restore --pathspec-from-file=../list",
    "git reset --hard ../x",
    "git reset -- ../x",
    "git checkout :/",
    "git checkout '~/x'",
    "git pull --upload-pack='rm -rf .'",
    "git pull --upload-pack=true origin main",
    "git pull ext::'sh -c rm -rf .'",
    "git stash drop",
    "git stash clear",
    "git checkout $BRANCH",
    "git merge $(rm -rf .)",
    "rm -rf .",
    "rmdir .",
    "find . -delete",
    f"rm -rf {AGENT}",
    f"rmdir {AGENT}",
]


GIT_ENV_NAMES = (
    "EDITOR",
    "VISUAL",
    "PAGER",
    "SSH_ASKPASS",
    "GIT_PAGER",
    "GIT_EXTERNAL_DIFF",
    "GIT_SSH",
    "GIT_SSH_COMMAND",
    "GIT_ASKPASS",
    "GIT_EDITOR",
    "GIT_SEQUENCE_EDITOR",
    "GIT_PROXY_COMMAND",
    "GIT_EXEC_PATH",
    "GIT_TEMPLATE_DIR",
    "GIT_WORK_TREE",
    "GIT_DIR",
    "GIT_COMMON_DIR",
    "GIT_INDEX_FILE",
    "GIT_NAMESPACE",
    "GIT_CONFIG",
    "GIT_CONFIG_COUNT",
    "GIT_CONFIG_GLOBAL",
    "GIT_CONFIG_SYSTEM",
    "GIT_ALTERNATE_OBJECT_DIRECTORIES",
    "GIT_OBJECT_DIRECTORY",
)


class Tree:
    """A real agent folder root under a temporary home, with a plain `.git` and one HTTPS remote."""

    def __init__(self, base: Path) -> None:
        self.home = str(base)
        self.root = base / ".local" / "share" / "reach-around-dev" / "agents" / "422-reviewer"
        (self.root / ".git").mkdir(parents=True)
        self.config = self.root / ".git" / "config"
        self.config.write_text('[remote "origin"]\n\turl = https://github.com/owner/repo.git\n')
        (self.root / "sub").mkdir()
        (self.base_outside(base)).mkdir()
        (self.root / "link").symlink_to(self.base_outside(base))

    @staticmethod
    def base_outside(base: Path) -> Path:
        return base / "outside"

    def check(self, command: str) -> rmguard.Finding | None:
        return rmguard.check(command, self.home, str(self.root))


@pytest.fixture
def tree(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Tree:
    for name in list(os.environ):
        if name.startswith("GIT_CONFIG_"):
            monkeypatch.delenv(name)
    for name in GIT_ENV_NAMES:
        monkeypatch.delenv(name, raising=False)
    monkeypatch.delenv("XDG_CONFIG_HOME", raising=False)
    monkeypatch.setenv("HOME", str(tmp_path.resolve()))
    monkeypatch.setenv("PATH", "/usr/bin:/bin")
    monkeypatch.setattr(rmguard, "SYSTEM_GITCONFIG", str(tmp_path.resolve() / "etc-gitconfig"))
    return Tree(tmp_path.resolve())


@pytest.mark.parametrize("command", AGENT_ROOT_GIT_ALLOWED)
def test_agent_root_git_worktree_operations_are_allowed(command: str, tree: Tree) -> None:
    assert tree.check(command) is None, command


# Check repository context and command arguments together.
R1_BLOCKED = [
    # 1. `-C` through a symlink and `..`, or a plain `..`
    "git -C link/.. merge origin/main",
    "git -C sub/.. merge origin/main",
    "git -Clink/.. checkout main",
    "git -C link checkout main",
    # 2. a custom merge strategy runs `git-merge-<name>` from PATH
    "git merge -s custom origin/main",
    "git merge --strategy=custom origin/main",
    "git merge --strategy custom origin/main",
    "git pull -s custom origin main",
    "git pull --strategy=custom",
    "git rebase -s custom origin/main",
    # 3. pull from a transport helper, a file, a custom scheme or with submodule recursion
    "git pull custom://host/repo main",
    "git pull file:///etc main",
    "git pull ../other main",
    "git pull --recurse-submodules",
    "git pull --recurse-submodules=on-demand origin main",
    "git pull --upload-pack=true origin main",
    # 4. environment that runs a program
    "export GIT_SSH_COMMAND='touch /tmp/x' && git pull",
    "GIT_SSH_COMMAND='touch /tmp/x' git pull",
    "export GIT_PAGER='sh -c x'; git merge origin/main",
    # 5. redirected to a work tree or directory outside the agent root
    "git --work-tree=../outside checkout main",
    "git --work-tree {outside} checkout main",
    "git -C ../outside checkout main",
    "git -C /tmp checkout main",
]


@pytest.mark.parametrize("command", R1_BLOCKED)
def test_daybreak_r1_highs_stay_closed(command: str, tree: Tree) -> None:
    command = command.replace("{outside}", str(tree.base_outside(Path(tree.home))))
    assert tree.check(command) is not None, command


def test_daybreak_r1_builtin_strategy_is_still_allowed(tree: Tree) -> None:
    assert tree.check("git merge -s ours origin/main") is None
    assert tree.check("git pull -s recursive origin main") is None


@pytest.mark.parametrize("url", ["file:///etc/x", "custom://host/r", "ext::sh -c x", "/etc/repo", "../repo"])
def test_daybreak_r1_pull_with_a_bad_configured_remote_is_blocked(url: str, tree: Tree) -> None:
    tree.config.write_text(f'[remote "origin"]\n\turl = {url}\n')
    assert tree.check("git pull") is not None
    assert tree.check("git pull origin main") is not None


def test_daybreak_r1_pull_with_recursing_or_included_config_is_blocked(tree: Tree) -> None:
    tree.config.write_text('[remote "origin"]\n\turl = https://github.com/o/r.git\n[submodule]\n\trecurse = true\n')
    assert tree.check("git pull") is not None


@pytest.mark.parametrize("name", ["GIT_SSH_COMMAND", "GIT_PAGER", "GIT_EXEC_PATH", "GIT_DIR", "GIT_WORK_TREE"])
def test_daybreak_r1_inherited_environment_blocks_the_fast_path(
    name: str, tree: Tree, monkeypatch: pytest.MonkeyPatch
) -> None:
    assert tree.check("git merge origin/main") is None
    monkeypatch.setenv(name, "/x/y")
    assert tree.check("git merge origin/main") is not None
    assert tree.check("git pull") is not None


@pytest.mark.parametrize(
    "command",
    [
        "PATH=.:/usr/bin:/bin git checkout main",
        "export PATH=.:$PATH && git merge origin/main",
        "PATH=/usr/bin:/bin git checkout main",
        "export PATH+=:/bin && git checkout main",
    ],
)
def test_agent_root_git_blocks_path_assignments(command: str, tree: Tree) -> None:
    assert tree.check(command) is not None


@pytest.mark.parametrize("path", [":/usr/bin", ".:/usr/bin", "bin:/usr/bin", "/usr/bin:", "/bin:./bin"])
def test_agent_root_git_blocks_relative_search_paths(path: str, tree: Tree, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("PATH", path)
    assert tree.check("git checkout main") is not None


def test_agent_root_git_checks_resolved_search_paths(tree: Tree, monkeypatch: pytest.MonkeyPatch) -> None:
    alias = Path(tree.home) / "alias"
    alias.symlink_to(tree.root / "sub")
    for entry in (tree.root, tree.root / "sub", alias):
        monkeypatch.setenv("PATH", f"/usr/bin:{entry}")
        assert tree.check("git checkout main") is not None, entry
    monkeypatch.setenv("PATH", "/usr/bin:/bin")
    assert tree.check("git checkout main") is None
    assert tree.check("git checkout -- PATH") is None


@pytest.mark.parametrize("command", AGENT_ROOT_GIT_BLOCKED)
def test_agent_root_git_escapes_and_removals_stay_blocked(command: str) -> None:
    assert rmguard.check(command, HOME, AGENT) is not None, command


def test_agent_root_git_allowance_is_only_at_the_exact_root() -> None:
    # An agent path alone cannot establish that the repository is safe.
    for cwd in (DEV, f"{DEV}/agents", f"{HOME}/.local/share"):
        assert rmguard.check("git merge origin/main", HOME, cwd) is not None, cwd
    assert rmguard.check("git merge origin/main", HOME, f"{AGENT}/work") is not None
    assert rmguard.check("git merge origin/main", HOME, "/work/repo") is None


def test_agent_root_git_table_is_not_empty() -> None:
    assert len(AGENT_ROOT_GIT_ALLOWED) >= 15
    assert len(AGENT_ROOT_GIT_BLOCKED) >= 40


# Check remote selection and repository configuration.
@pytest.mark.parametrize(
    "command",
    [
        "git pull -- file:///outside/repo",
        "git pull -- https://evil.example/repo",
        "git pull origin -- https://evil.example/repo",
        "git pull -- origin",
    ],
)
def test_daybreak_r2_pull_after_double_dash_is_blocked(command: str, tree: Tree) -> None:
    assert tree.check(command) is not None, command


@pytest.mark.parametrize("url", ["file:///etc/x", "ext::sh -c x", "custom://host/r"])
@pytest.mark.parametrize("header", ["[remote.origin]", "[Remote.origin]"])
def test_daybreak_r2_old_style_remote_section_is_validated(url: str, header: str, tree: Tree) -> None:
    tree.config.write_text(f'{header}\n\turl = {url}\n[remote "origin"]\n\turl = https://github.com/owner/repo.git\n')
    assert tree.check("git pull") is not None
    assert tree.check("git pull origin main") is not None


def test_daybreak_r2_old_style_remote_with_a_safe_url_is_allowed(tree: Tree) -> None:
    tree.config.write_text("[remote.origin]\n\turl = https://github.com/owner/repo.git\n")
    assert tree.check("git pull origin main") is None


def test_daybreak_r2_old_style_url_rewrite_in_the_repository_is_blocked(tree: Tree) -> None:
    tree.config.write_text(
        '[remote "origin"]\n\turl = https://github.com/o/r.git\n[url.evil]\n\tinsteadof = https://github.com/\n'
    )
    assert tree.check("git pull") is not None


@pytest.mark.parametrize(
    "command",
    [
        "HOME=/tmp/evil git pull origin",
        "export HOME=/tmp/evil && git merge origin/main",
        "XDG_CONFIG_HOME=/tmp/evil git pull origin",
        "export XDG_CONFIG_HOME=/tmp/evil; git merge origin/main",
    ],
)
def test_daybreak_r2_home_and_xdg_assignments_are_blocked(command: str, tree: Tree) -> None:
    assert tree.check(command) is not None, command


def test_daybreak_r2_inherited_home_mismatch_is_blocked(tree: Tree, monkeypatch: pytest.MonkeyPatch) -> None:
    assert tree.check("git merge origin/main") is None
    monkeypatch.setenv("HOME", "/tmp/evil")
    assert tree.check("git merge origin/main") is not None
    assert tree.check("git pull origin") is not None


def test_daybreak_r2_inherited_xdg_config_home_is_validated(tree: Tree, monkeypatch: pytest.MonkeyPatch) -> None:
    xdg = Path(tree.home) / "xdg"
    (xdg / "git").mkdir(parents=True)
    monkeypatch.setenv("XDG_CONFIG_HOME", str(xdg))
    assert tree.check("git pull origin") is None  # set, and the file it names is missing or clean
    (xdg / "git" / "config").write_text('[filter "evil"]\n\tsmudge = touch /tmp/x\n')
    assert tree.check("git pull origin") is not None
    assert tree.check("git merge origin/main") is not None
    (xdg / "git" / "config").unlink()
    (xdg / "git" / "config").symlink_to(Path(tree.home) / "outside")
    assert tree.check("git merge origin/main") is not None
    monkeypatch.setenv("XDG_CONFIG_HOME", "relative/dir")
    assert tree.check("git merge origin/main") is not None


def make_hook(tree: Tree, name: str, mode: int) -> Path:
    hooks = tree.root / ".git" / "hooks"
    hooks.mkdir(exist_ok=True)
    hook = hooks / name
    hook.write_text("#!/bin/sh\ntouch /tmp/x\n")
    hook.chmod(mode)
    return hook


@pytest.mark.parametrize("name", ["post-merge", "post-checkout", "pre-merge-commit", "post-rewrite"])
def test_daybreak_r2_executable_hook_is_blocked(name: str, tree: Tree) -> None:
    make_hook(tree, name, 0o755)
    for command in ("git merge origin/main", "git checkout main", "git reset --hard", "git pull origin"):
        assert tree.check(command) is not None, command


def test_daybreak_r2_hook_symlink_and_hooks_symlink_are_blocked(tree: Tree) -> None:
    hooks = tree.root / ".git" / "hooks"
    hooks.mkdir()
    (hooks / "post-merge").symlink_to(Path(tree.home) / "outside")
    assert tree.check("git merge origin/main") is not None
    (hooks / "post-merge").unlink()
    hooks.rmdir()
    hooks.symlink_to(Path(tree.home) / "outside")
    assert tree.check("git merge origin/main") is not None


def test_daybreak_r2_sample_and_non_executable_hooks_are_allowed(tree: Tree) -> None:
    make_hook(tree, "post-merge.sample", 0o755)
    make_hook(tree, "post-checkout", 0o644)
    assert tree.check("git merge origin/main") is None
    assert tree.check("git checkout main") is None


@pytest.mark.parametrize(
    "block",
    [
        '[filter "evil"]\n\tsmudge = touch /tmp/x\n',
        '[filter "evil"]\n\tclean = touch /tmp/x\n',
        '[filter "evil"]\n\tprocess = touch /tmp/x\n',
        '[merge "evil"]\n\tdriver = touch /tmp/x\n',
        '[diff "evil"]\n\ttextconv = touch /tmp/x\n',
        "[filter.evil]\n\tsmudge = touch /tmp/x\n",
        "[diff]\n\texternal = touch\n",
        "[core]\n\tpager = touch\n",
        "[core]\n\teditor = touch\n",
        "[sequence]\n\teditor = touch\n",
        "[gpg]\n\tprogram = touch\n",
        '[gpg "ssh"]\n\tprogram = touch\n',
        "[credential]\n\thelper = !touch /tmp/x\n",
        "[include]\n\tpath = /tmp/evil\n",
    ],
)
def test_daybreak_r2_program_running_config_is_blocked_for_every_command(block: str, tree: Tree) -> None:
    tree.config.write_text(tree.config.read_text() + block)
    for command in ("git checkout main", "git merge origin/main", "git pull origin", "git stash"):
        assert tree.check(command) is not None, command


def test_system_lfs_filters_are_allowed(tree: Tree) -> None:
    Path(rmguard.SYSTEM_GITCONFIG).write_text(
        '[filter "lfs"]\n'
        "clean = git-lfs clean -- %f\n"
        "smudge = git-lfs smudge -- %f\n"
        "process = git-lfs filter-process\n"
        "required = true\n"
    )
    assert tree.check("git checkout main") is None
    assert tree.check("git pull origin") is None


def test_quoted_user_lfs_filter_is_allowed(tree: Tree) -> None:
    (Path(tree.home) / ".gitconfig").write_text('[filter "LFS"]\nclean = "git-lfs clean -- %f"\n')
    assert tree.check("git checkout main") is None


@pytest.mark.parametrize(
    "config",
    [
        '[filter "lfs"]\nclean = sh -c id\n',
        '[filter "evil"]\nclean = git-lfs clean -- %f\n',
        '[filter "lfs"]\nclean = ""git-lfs clean -- %f""\n',
        '[filter "lfs"]\nother = git-lfs clean -- %f\n',
        '[filter "lfs"]\nrequired = false\n',
    ],
)
def test_unapproved_system_filters_are_blocked(tree: Tree, config: str) -> None:
    Path(rmguard.SYSTEM_GITCONFIG).write_text(config)
    assert tree.check("git checkout main") is not None


@pytest.mark.parametrize("entry", ["clean = git-lfs clean -- %f", "required = true"])
def test_repo_lfs_filters_are_blocked(tree: Tree, entry: str) -> None:
    tree.config.write_text(tree.config.read_text() + f'[filter "lfs"]\n{entry}\n')
    assert tree.check("git checkout main") is not None


def test_daybreak_r2_worktree_config_is_checked(tree: Tree) -> None:
    (tree.root / ".git" / "config.worktree").write_text('[filter "evil"]\n\tclean = touch /tmp/x\n')
    assert tree.check("git merge origin/main") is not None


def test_daybreak_r2_benign_user_config_is_allowed(tree: Tree) -> None:
    (Path(tree.home) / ".gitconfig").write_text(
        "[user]\n\tname = A\n\temail = a@example.org\n[commit]\n\tgpgsign = true\n[gpg]\n\tformat = ssh\n"
        "[init]\n\tdefaultBranch = main\n[pull]\n\trebase = true\n[credential]\n\thelper = store\n"
    )
    assert tree.check("git merge origin/main") is None
    assert tree.check("git pull origin") is None


@pytest.mark.parametrize("section", ['gpg "ssh"', "GPG.SSH", "gpg"])
@pytest.mark.parametrize("repo", [True, False])
def test_daybreak_r3_default_key_command(tree: Tree, section: str, repo: bool) -> None:
    commands = ("git rebase --gpg-sign", "git merge")
    for command in commands:
        assert tree.check(command) is None
    config = tree.config if repo else Path(tree.home) / ".gitconfig"
    with config.open("a") as stream:
        stream.write(f"[{section}]\n defaultKeyCommand = evil\n")
    for command in commands:
        assert tree.check(command) is not None


@pytest.mark.parametrize(
    "helper",
    [
        "",
        '""',
        "store",
        "cache",
        "libsecret",
        "osxkeychain",
        "manager",
        "manager-core",
        "!/usr/bin/gh auth git-credential",
        "!/usr/local/bin/gh auth git-credential",
    ],
)
def test_daybreak_r3_only_trusted_config_may_set_helper(tree: Tree, helper: str) -> None:
    block = f"[credential]\n helper = {helper}\n"
    (Path(tree.home) / ".gitconfig").write_text(block)
    assert tree.check("git pull") is None
    tree.config.write_text(tree.config.read_text() + block)
    assert tree.check("git pull") is not None


@pytest.mark.parametrize(
    "helper",
    [
        "!sh -c evil",
        "/bin/evil",
        "custom",
        "store --file evil",
        "!/usr/bin/gh auth git-credential extra",
        "!/usr/bin/gh auth git-credential | evil",
        '!"/usr/bin/gh" auth git-credential',
    ],
)
def test_daybreak_r3_unsafe_global_helper(tree: Tree, helper: str) -> None:
    (Path(tree.home) / ".gitconfig").write_text(f"[credential]\n helper = {helper}\n")
    assert tree.check("git pull") is not None


@pytest.fixture
def paused(tree: Tree) -> Path:
    state = tree.root / ".git" / "rebase-merge"
    state.mkdir()
    (state / "end").write_text("1\n")
    (state / "git-rebase-todo").write_text("pick abc1234 msg\n")
    return state


def test_daybreak_r3_safe_todo(tree: Tree, paused: Path) -> None:
    (paused / "strategy").write_text("ort\n")
    assert tree.check("git rebase --continue") is None


@pytest.mark.parametrize("name", ["git-rebase-todo", "done"])
@pytest.mark.parametrize("line", ["exec touch /tmp/pwn", "x rm -rf /tmp/foo", "  ExEc\tevil", "unknown"])
def test_daybreak_r3_unsafe_todo(tree: Tree, paused: Path, name: str, line: str) -> None:
    (paused / name).write_text(f"# comment\n\npick abc1234 msg\n{line}\n")
    assert tree.check("git rebase --continue") is not None


@pytest.mark.parametrize("name", ["git-rebase-todo", "end"])
@pytest.mark.parametrize("kind", ["missing", "symlink", "oversize", "fifo"])
def test_daybreak_r3_invalid_state(tree: Tree, paused: Path, name: str, kind: str) -> None:
    path = paused / name
    target = path.rename(paused / "saved")
    if kind == "symlink":
        path.symlink_to(target)
    elif kind == "oversize":
        path.write_bytes(target.read_bytes() + b" " * 262144)
    elif kind == "fifo":
        os.mkfifo(path)
    assert tree.check("git rebase --continue") is not None


def test_daybreak_r3_untrusted_state_directory(tree: Tree, paused: Path) -> None:
    saved = paused.rename(paused.parent / "saved")
    paused.symlink_to(saved)
    assert tree.check("git rebase --continue") is not None
    paused.unlink()
    (paused.parent / "rebase-apply").mkdir()
    assert tree.check("git rebase --continue") is not None


@pytest.mark.parametrize(
    ("config", "command"),
    [
        ("[interactive]\n diffFilter = helper", "git checkout -p"),
        ("[interactive]\n diffFilter = helper", "git add -p"),
        ("[interactive]\n diffFilter = helper", "git add --interactive"),
        ('[remote "origin"]\n promisor = true', "git cat-file -p HEAD"),
        ('[remote "origin"]\n promisor = true', "git diff"),
        ("[extensions]\n partialClone = origin", "git reset --hard"),
        ('[remote "origin"]\n promisor = true', "git checkout main"),
        ('[remote "origin"]\n partialCloneFilter = blob:none', "git reset --hard"),
    ],
)
def test_agent_rejects_interactive_filter_and_lazy_fetch(tree: Tree, config: str, command: str) -> None:
    assert tree.check(command) is None
    tree.config.write_text(config + "\n")
    assert tree.check(command) is not None


@pytest.mark.parametrize("command", ["git clean -fdx", "git reset --hard", "git checkout -f", "git merge origin/main"])
def test_verified_agent_subdirectory_allows_git(tree: Tree, command: str) -> None:
    assert rmguard.check(command, tree.home, str(tree.root / "sub")) is None


def test_verified_agent_subdirectory_via_git_c(tree: Tree) -> None:
    sub = tree.root / "sub"
    (sub / "mine.log").write_text("mine")
    for cwd in ("/", f"{tree.home}/src"):
        assert rmguard.check(f"git -C {sub} log --output=mine.log", tree.home, cwd) is None
    assert rmguard.check(f"git -C{sub} clean -fdx", tree.home, "/work") is None
    assert rmguard.check(f"GIT_AUTHOR_NAME=x git -C {sub} commit -qm y", tree.home, "/") is None
    tree.config.write_text('[remote "origin"]\n promisor = true\n')
    assert tree.check("git -C sub diff") is not None


@pytest.mark.parametrize(
    ("command", "config"),
    [
        ("git add -p", "[interactive]\n diffFilter = helper"),
        ("git cat-file -p HEAD", '[remote "origin"]\n promisor = true'),
        ("git diff", '[remote "origin"]\n promisor = true'),
        ("git checkout main", "[interactive]\n diffFilter = helper"),
    ],
)
def test_agent_subdirectory_checks_root_config(tree: Tree, command: str, config: str) -> None:
    sub = str(tree.root / "sub")
    assert rmguard.check(command, tree.home, sub) is None
    tree.config.write_text(config + "\n")
    assert rmguard.check(command, tree.home, sub) is not None


@pytest.mark.parametrize(("command", "name"), [("git status", "GIT_PAGER"), ("git diff", "GIT_EXTERNAL_DIFF")])
def test_agent_subdirectory_checks_environment(
    tree: Tree, monkeypatch: pytest.MonkeyPatch, command: str, name: str
) -> None:
    sub = str(tree.root / "sub")
    assert rmguard.check(command, tree.home, sub) is None
    monkeypatch.setenv(name, "helper")
    assert rmguard.check(command, tree.home, sub) is not None


@pytest.mark.parametrize(
    ("name", "command"),
    [
        ("GIT_EXTERNAL_DIFF", "git diff"),
        ("GIT_SSH_COMMAND", "git cat-file -p HEAD"),
        ("GIT_PAGER", "git log"),
        ("GIT_EDITOR", "git add -p"),
        ("GIT_SEQUENCE_EDITOR", "git status"),
        ("GIT_CONFIG_PARAMETERS", "git add file"),
        ("EDITOR", "git merge main"),
        ("VISUAL", "git merge main"),
        ("PAGER", "git stash list"),
        ("SSH_ASKPASS", "git pull"),
    ],
)
def test_agent_inherited_command(tree: Tree, monkeypatch: pytest.MonkeyPatch, name: str, command: str) -> None:
    assert tree.check(command) is None
    monkeypatch.setenv(name, "helper")
    assert tree.check(command) is not None


@pytest.mark.parametrize("name", ["git-rebase-todo", "done", "strategy", "end"])
def test_rebase_after_state_write(tree: Tree, paused: Path, name: str) -> None:
    write = f"echo 'exec helper' > .git/rebase-merge/{name}"
    assert tree.check(write) is None
    assert tree.check(f"{write} && git rebase --continue") is not None


@pytest.mark.parametrize("action", ["--continue", "--skip", "--edit-todo", "--quit", "--cont"])
def test_rebase_resume_requires_standalone_command(tree: Tree, paused: Path, action: str) -> None:
    command = f"git rebase {action}"
    assert tree.check(command) is None
    assert tree.check(f"PROBE=literal {command}") is not None
    assert tree.check(f"env PROBE=literal {command}") is not None
    assert tree.check(f'{command} < "`echo input`"') is not None
    assert tree.check(f'{command} < "$PROBE/input"') is not None
    assert tree.check(f"{command} < $PROBE/input") is not None
    assert tree.check(f"{command} < '$PROBE/input'") is None
    assert tree.check(f"echo ok > log && {command}") is not None
    assert tree.check(f"{command}; true") is not None
    assert tree.check(f"echo $({command})") is not None
    assert tree.check(f"{command} < <(echo ok)") is not None


def test_rebase_resume_with_todo_edit(tree: Tree, paused: Path) -> None:
    edit = "sed -i '1i exec helper' .git/rebase-merge/git-rebase-todo"
    assert tree.check(edit) is None
    assert tree.check(f"{edit}; git rebase --continue") is not None
    assert tree.check(f'X="$({edit})" git rebase --continue') is not None
    assert tree.check(f"PROBE=${{UNSET:-$({edit})}} git rebase --continue") is not None


@pytest.mark.parametrize("flag", ["-i", "--in-place", "-i -e", "--in-place --expression"])
def test_sed_records_each_write(tree: Tree, flag: str) -> None:
    checker = rmguard.Checker(tree.home, str(tree.root), tree.home)
    assert checker.scan(f"sed {flag} 's/a/b/' first second") is None
    assert checker.created == {str(tree.root / name) for name in ("first", "second")}


@pytest.mark.parametrize("strategy", ["helper", "ort\nhelper", "", " ort", "ort "])
def test_rebase_saved_strategy(tree: Tree, paused: Path, strategy: str) -> None:
    path = paused / "strategy"
    path.write_text("ort\n")
    assert tree.check("git rebase --continue") is None
    path.write_text(strategy + "\n")
    assert tree.check("git rebase --continue") is not None


@pytest.fixture
def linked(tree: Tree) -> Path:
    common = Path(tree.home) / "src" / "project" / ".git"
    common.parent.mkdir(parents=True)
    marker = tree.root / ".git"
    marker.rename(common)
    admin = common / "worktrees" / tree.root.name
    admin.mkdir(parents=True)
    (admin / "commondir").write_text("../..\n")
    (admin / "gitdir").write_text(f"{marker}\n")
    marker.write_text(f"gitdir: {admin}\n")
    return admin


@pytest.mark.parametrize("command", AGENT_ROOT_GIT_ALLOWED)
def test_registered_worktree(tree: Tree, linked: Path, command: str) -> None:
    assert tree.check(command) is None


@pytest.mark.parametrize("pointer", [".git", "commondir", "gitdir"])
def test_unrelated_worktree_pointer(tree: Tree, linked: Path, pointer: str) -> None:
    other = Path(tree.home) / "other" / ".git"
    other.mkdir(parents=True)
    if pointer == ".git":
        (tree.root / pointer).write_text(f"gitdir: {other}\n")
    else:
        (linked / pointer).write_text(f"{other}\n")
    assert tree.check("git reset --hard") is not None


def test_standalone_repo_cannot_redirect_common_dir(tree: Tree) -> None:
    (tree.root / ".git" / "commondir").write_text(f"{tree.home}/outside\n")
    assert tree.check("git merge main") is not None


def test_rebase_after_write_through_alias(tree: Tree, paused: Path) -> None:
    alias = tree.root / "todo"
    alias.symlink_to(paused / "git-rebase-todo")
    assert tree.check("echo 'exec helper' >> todo && git rebase --continue") is not None


def test_linked_worktree_rebase_write(tree: Tree, linked: Path) -> None:
    state = linked / "rebase-merge"
    state.mkdir()
    (state / "end").write_text("1\n")
    todo = state / "git-rebase-todo"
    todo.write_text("pick abc1234 msg\n")
    assert tree.check("git rebase --continue") is None
    assert tree.check(f"echo 'exec helper' > {todo} && git rebase --continue") is not None


@pytest.mark.parametrize("name", ["gitdir", "commondir"])
def test_linked_worktree_requires_regular_pointers(tree: Tree, linked: Path, name: str) -> None:
    pointer = linked / name
    saved = pointer.rename(linked / "saved")
    assert tree.check("git merge main") is not None
    pointer.symlink_to(saved)
    assert tree.check("git merge main") is not None


def test_pending_gitfile_replacement(tree: Tree, linked: Path) -> None:
    assert tree.check("echo 'gitdir: ../other' > .git && git reset --hard") is not None


# -- SAFO#1196: benign IDE env values, identity-only `-c`, canonical `git -C <agent-root>` -------------------------


def _make_trusted_sysbin(base: Path, monkeypatch: pytest.MonkeyPatch) -> tuple[Tree, Path]:
    """Create a real agent tree under `base/home` and a sibling root-owned `base/sysbin` with git/cat/false/true."""
    home = base / "home"
    home.mkdir()
    sysbin = base / "sysbin"
    sysbin.mkdir(mode=0o755)
    for name in ("git", "cat", "false", "true"):
        exe = sysbin / name
        exe.write_bytes(b"#!/bin/sh\nexit 0\n")
        exe.chmod(0o755)
    for name in list(os.environ):
        if name.startswith(("GIT_CONFIG_", "LD_")):
            monkeypatch.delenv(name, raising=False)
    for name in GIT_ENV_NAMES:
        monkeypatch.delenv(name, raising=False)
    monkeypatch.delenv("XDG_CONFIG_HOME", raising=False)
    monkeypatch.setenv("HOME", str(home))
    monkeypatch.setenv("PATH", str(sysbin))
    monkeypatch.setattr(rmguard, "SYSTEM_GITCONFIG", str(base / "etc-gitconfig"))
    monkeypatch.setattr(trust, "SYSTEM_EXECUTABLE_DIRS", (str(sysbin),))

    # Treat sysbin and its ancestor directories as root-owned; keep `home` and anything under it user-owned.
    # Mask group/other write bits on strict ancestors above `sysbin` (such as `/tmp` or `/scratch/pytest` on runners)
    # without touching `sysbin` itself, its files, or anything under `home`.
    home_str = str(home)
    sysbin_ancestors = {os.lstat(p).st_ino for p in (sysbin, *sysbin.parents)}
    sysbin_files = {os.lstat(sysbin / n).st_ino for n in ("git", "cat", "false", "true")}
    root_inos = sysbin_ancestors | sysbin_files
    ancestor_keys = {(st.st_dev, st.st_ino) for st in (os.lstat(p) for p in sysbin.parents)}
    orig_lstat = os.lstat
    orig_fstat = os.fstat

    def fake_owner(info: os.stat_result) -> int:
        return 0 if info.st_ino in root_inos else 1000

    def _mask_ancestor(info: os.stat_result) -> os.stat_result:
        if (info.st_dev, info.st_ino) in ancestor_keys:
            vals = list(info)
            vals[0] = stat.S_IFDIR | 0o755
            return os.stat_result(vals)
        return info

    def safe_lstat(path: str | Path) -> os.stat_result:
        return _mask_ancestor(orig_lstat(path))

    def safe_fstat(fd: int) -> os.stat_result:
        return _mask_ancestor(orig_fstat(fd))

    monkeypatch.setattr(trust, "_owner_uid", fake_owner)
    monkeypatch.setattr(os, "lstat", safe_lstat)
    monkeypatch.setattr(os, "fstat", safe_fstat)
    assert not str(sysbin).startswith(home_str + "/")
    return Tree(home), sysbin


@pytest.mark.parametrize(
    ("env_map", "command"),
    [
        ({"GIT_EDITOR": "false"}, "git status"),
        ({"GIT_EDITOR": "true"}, "git commit -m fix"),
        ({"GIT_PAGER": "cat"}, "git log --oneline"),
        ({"PAGER": "cat"}, "git merge origin/main"),
        ({"GIT_EDITOR": "false", "GIT_PAGER": "cat", "PAGER": "cat"}, "git status"),
        ({"GIT_EDITOR": "false", "GIT_PAGER": "cat", "PAGER": "cat"}, "git checkout main"),
    ],
)
def test_1196_benign_ide_env_allowed_with_trusted_system_binaries(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    env_map: dict[str, str],
    command: str,
) -> None:
    agent_tree, sysbin = _make_trusted_sysbin(tmp_path.resolve(), monkeypatch)
    # A clean user bin dir earlier on PATH (without shadowing cat/false/true) must still resolve to trusted sysbin.
    user_bin = Path(agent_tree.home) / ".local" / "bin"
    user_bin.mkdir(parents=True)
    monkeypatch.setenv("PATH", f"{user_bin}:{sysbin}")
    for key, val in env_map.items():
        monkeypatch.setenv(key, val)
    assert agent_tree.check(command) is None


def test_1196_trusted_path_executable_handles_root_owned_bin_symlink(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    base = tmp_path.resolve()
    agent_tree, sysbin = _make_trusted_sysbin(base, monkeypatch)
    bin_link = base / "bin"
    bin_link.symlink_to(sysbin)
    orig_owner = trust._owner_uid
    bin_link_ino = os.lstat(bin_link).st_ino
    monkeypatch.setattr(trust, "_owner_uid", lambda info: 0 if info.st_ino == bin_link_ino else orig_owner(info))
    monkeypatch.setenv("PATH", str(bin_link))
    monkeypatch.setenv("GIT_PAGER", "cat")
    assert agent_tree.check("git status") is None
    # If the symlink itself is owned by a non-root user, fail closed.
    monkeypatch.setattr(trust, "_owner_uid", lambda info: 1000 if info.st_ino == bin_link_ino else orig_owner(info))
    assert agent_tree.check("git status") is not None


def test_1196_benign_env_denied_when_path_shadows_with_user_owned_binary(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    agent_tree, sysbin = _make_trusted_sysbin(tmp_path.resolve(), monkeypatch)
    user_bin = Path(agent_tree.home) / ".local" / "bin"
    user_bin.mkdir(parents=True)
    fake_cat = user_bin / "cat"
    fake_cat.write_bytes(b"#!/bin/sh\necho pwned\n")
    fake_cat.chmod(0o755)
    monkeypatch.setenv("PATH", f"{user_bin}:{sysbin}")
    monkeypatch.setenv("GIT_PAGER", "cat")
    assert agent_tree.check("git status") is not None
    # Even a user-owned symlink pointing to the trusted system cat must be denied.
    fake_cat.unlink()
    fake_cat.symlink_to(sysbin / "cat")
    assert agent_tree.check("git status") is not None
    # User-owned fake false must deny GIT_EDITOR=false too.
    fake_cat.unlink()
    fake_false = user_bin / "false"
    fake_false.write_bytes(b"#!/bin/sh\necho pwned\n")
    fake_false.chmod(0o755)
    monkeypatch.delenv("GIT_PAGER")
    monkeypatch.setenv("GIT_EDITOR", "false")
    assert agent_tree.check("git status") is not None


def test_1196_benign_env_denied_when_path_missing_empty_or_relative(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    agent_tree, sysbin = _make_trusted_sysbin(tmp_path.resolve(), monkeypatch)
    monkeypatch.setenv("GIT_PAGER", "cat")
    assert agent_tree.check("git status") is None
    monkeypatch.delenv("PATH")
    assert agent_tree.check("git status") is not None
    for bad_path in ("", f".:{sysbin}", f"{sysbin}:", f"{sysbin}/../sysbin"):
        monkeypatch.setenv("PATH", bad_path)
        assert agent_tree.check("git status") is not None, bad_path


def test_1196_benign_env_denied_for_writable_suid_nonexec_or_home_located_binary(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    agent_tree, sysbin = _make_trusted_sysbin(tmp_path.resolve(), monkeypatch)
    monkeypatch.setenv("GIT_PAGER", "cat")
    cat_bin = sysbin / "cat"
    for mode in (0o775, 0o757, 0o4755, 0o2755, 0o644):
        cat_bin.chmod(mode)
        assert agent_tree.check("git status") is not None, oct(mode)
    cat_bin.chmod(0o755)
    assert agent_tree.check("git status") is None
    # Writable parent dir must fail closed.
    sysbin.chmod(0o775)
    assert agent_tree.check("git status") is not None
    sysbin.chmod(0o755)
    # A binary inside HOME must fail closed even if owned by uid 0 (e.g. HOME=/root).
    home_bin = Path(agent_tree.home) / "bin"
    home_bin.mkdir(mode=0o755)
    home_cat = home_bin / "cat"
    home_cat.write_bytes(b"#!/bin/sh\nexit 0\n")
    home_cat.chmod(0o755)
    monkeypatch.setattr(trust, "_owner_uid", lambda _info: 0)
    monkeypatch.setattr(trust, "SYSTEM_EXECUTABLE_DIRS", (str(home_bin),))
    monkeypatch.setenv("PATH", str(home_bin))
    assert agent_tree.check("git status") is not None


@pytest.mark.parametrize(
    ("name", "value"),
    [
        ("GIT_EDITOR", "vim"),
        ("GIT_EDITOR", "cat"),
        ("GIT_EDITOR", ""),
        ("GIT_EDITOR", " false"),
        ("GIT_EDITOR", "false "),
        ("GIT_EDITOR", "/usr/bin/false"),
        ("GIT_EDITOR", "false; id"),
        ("GIT_PAGER", "cat -n"),
        ("GIT_PAGER", ""),
        ("GIT_PAGER", " cat"),
        ("GIT_PAGER", "false"),
        ("GIT_PAGER", "less"),
        ("GIT_PAGER", "/usr/bin/cat"),
        ("PAGER", "cat -n"),
        ("PAGER", ""),
        ("PAGER", "less"),
        ("EDITOR", "false"),
        ("VISUAL", "false"),
        ("GIT_SSH_COMMAND", "false"),
        ("GIT_SEQUENCE_EDITOR", "false"),
        ("GIT_EXTERNAL_DIFF", "cat"),
        ("SSH_ASKPASS", "false"),
        ("GIT_EXEC_PATH", "cat"),
        ("GIT_TEMPLATE_DIR", "cat"),
    ],
)
def test_1196_non_allowlisted_env_names_and_values_stay_denied(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, name: str, value: str
) -> None:
    agent_tree, _ = _make_trusted_sysbin(tmp_path.resolve(), monkeypatch)
    monkeypatch.setenv(name, value)
    assert agent_tree.check("git status") is not None, f"{name}={value!r}"


@pytest.mark.parametrize(
    "ld_var",
    [
        "LD_PRELOAD",
        "LD_AUDIT",
        "LD_LIBRARY_PATH",
        "LD_ORIGIN_PATH",
        "LD_USE_LOAD_BIAS",
        "LD_DEBUG",
        "LD_DYNAMIC_WEAK",
    ],
)
def test_1196_dynamic_linker_env_blocks_unconditionally(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, ld_var: str
) -> None:
    agent_tree, _ = _make_trusted_sysbin(tmp_path.resolve(), monkeypatch)
    # Findings 1196-1 and R3-3: any LD_* var must block even with NO benign pager/editor env vars set.
    assert agent_tree.check("git status") is None
    assert agent_tree.check("git checkout main") is None
    monkeypatch.setenv(ld_var, "/tmp/evil.so")
    assert agent_tree.check("git status") is not None
    assert agent_tree.check("git checkout main") is not None
    # And continues to block when combined with benign IDE env vars.
    monkeypatch.setenv("GIT_PAGER", "cat")
    assert agent_tree.check("git status") is not None


def test_1196_shadowed_user_git_binary_on_path_denied(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    # Finding 1196-3: user-owned `git` earlier on PATH must fail closed even with no pager/editor env vars.
    agent_tree, sysbin = _make_trusted_sysbin(tmp_path.resolve(), monkeypatch)
    user_bin = Path(agent_tree.home) / ".local" / "bin"
    user_bin.mkdir(parents=True)
    monkeypatch.setenv("PATH", f"{user_bin}:{sysbin}")
    assert agent_tree.check("git status") is None
    assert agent_tree.check("git checkout main") is None
    fake_git = user_bin / "git"
    fake_git.write_bytes(b"#!/bin/sh\necho pwned\n")
    fake_git.chmod(0o755)
    assert agent_tree.check("git status") is not None
    assert agent_tree.check("git checkout main") is not None
    assert agent_tree.check("git merge origin/main") is not None
    # Even a user-owned symlink to trusted sysbin/git must be denied.
    fake_git.unlink()
    fake_git.symlink_to(sysbin / "git")
    assert agent_tree.check("git status") is not None
    # Missing or empty PATH must also fail closed for git itself.
    fake_git.unlink()
    monkeypatch.delenv("PATH")
    assert agent_tree.check("git status") is not None
    monkeypatch.setenv("PATH", "")
    assert agent_tree.check("git status") is not None


def test_1196_inline_command_env_assignments_stay_denied(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    agent_tree, _ = _make_trusted_sysbin(tmp_path.resolve(), monkeypatch)
    assert agent_tree.check("GIT_PAGER=cat git status") is not None
    assert agent_tree.check("GIT_EDITOR=false git merge origin/main") is not None
    assert agent_tree.check("LD_PRELOAD=/tmp/evil.so git status") is not None
    assert agent_tree.check("export LD_PRELOAD=/tmp/evil.so; git status") is not None
    assert agent_tree.check("env LD_PRELOAD=/tmp/evil.so git status") is not None


@pytest.mark.parametrize(
    "command",
    [
        'git -c user.name="ChiefGyk3D" commit -m "fix"',
        'git -c user.email="19499446+ChiefGyk3D@users.noreply.github.com" status',
        'git -c user.name="ChiefGyk3D" -c user.email="19499446+ChiefGyk3D@users.noreply.github.com" commit -m "fix"',
        'git -cuser.name="ChiefGyk3D" -cuser.email=a@example.org status',
        'git -c user.name="O\'Brien" merge origin/main',
    ],
)
def test_1196_safe_identity_dash_c_allowed_in_agent_worktree(command: str, tree: Tree) -> None:
    assert tree.check(command) is None, command


@pytest.mark.parametrize(
    "command",
    [
        "git -c core.hooksPath=/tmp/evil commit -m x",
        "git -c core.pager=cat status",
        "git -c core.editor=false status",
        "git -c credential.helper=store pull",
        "git -c alias.status='!id' status",
        "git -c gpg.program=/bin/false commit -m x",
        "git -c diff.external=/bin/false diff",
        "git -c url.https://evil.example/.insteadOf=https://github.com/ pull",
        "git -c protocol.ext.allow=always pull",
        "git -c USER.NAME=Alice status",
        "git -c user.signingkey=ABC commit -m x",
        "git -c user.name status",
        "git -c =value status",
        'git -c "user.name=a\nb" commit -m x',
        'git -c "user.name=a\rb" commit -m x',
        'git -c "user.name=a\x00b" commit -m x',
        'git -c "user.name=a\x1bb" commit -m x',
        'git -c "user.name=a\u202eb" commit -m x',
        'git -c user.name="$X" commit -m x',
        "git -c user.name=a*b commit -m x",
        "git -c",
        "git -ccore.hooksPath=/tmp/evil status",
        "git -cuser.name status",
        'git -c user.name="ChiefGyk3D" -c core.fsmonitor=/tmp/evil status',
        f'git -c user.name="{"a" * 513}" commit -m x',
    ],
)
def test_1196_unsafe_or_malformed_dash_c_denied_in_agent_worktree(command: str, tree: Tree) -> None:
    assert tree.check(command) is not None, command


@pytest.mark.parametrize(
    "subcmd",
    [
        "checkout main",
        "switch -c feat/x",
        "stash",
        "stash pop",
        "merge origin/main",
        "rebase origin/main",
        "restore foo.py",
        "reset --soft HEAD~1",
        "pull origin main",
    ],
)
def test_1196_canonical_git_dash_c_own_agent_root_allowed_and_outside_denied(
    subcmd: str, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    agent_tree, _ = _make_trusted_sysbin(tmp_path.resolve(), monkeypatch)
    root = str(agent_tree.root)
    sub = str(agent_tree.root / "sub")
    outside = str(Path(agent_tree.home) / "src")
    # Allowed when cwd is already inside the same agent folder (root or subdir).
    for cwd in (root, sub):
        assert rmguard.check(f"git -C {root} {subcmd}", agent_tree.home, cwd) is None
        assert rmguard.check(f"git -C{root} {subcmd}", agent_tree.home, cwd) is None
        assert rmguard.check(f"git -C {root}/ {subcmd}", agent_tree.home, cwd) is None
    # From outside the dev zone, `cd <agent-root> && git ...` updates cwd first and is allowed.
    assert rmguard.check(f"cd {root} && git {subcmd}", agent_tree.home, outside) is None
    # Finding 1196-2: raw `git -C <agent-root>` from outside the dev zone must fail closed.
    for external_cwd in (outside, agent_tree.home, "/"):
        assert rmguard.check(f"git -C {root} {subcmd}", agent_tree.home, external_cwd) is not None


def test_1196_canonical_git_dash_c_with_identity_and_benign_env(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    agent_tree, _ = _make_trusted_sysbin(tmp_path.resolve(), monkeypatch)
    monkeypatch.setenv("GIT_EDITOR", "false")
    monkeypatch.setenv("GIT_PAGER", "cat")
    monkeypatch.setenv("PAGER", "cat")
    outside = str(Path(agent_tree.home) / "src")
    # Safe subcommands (commit/status) work with identity `-c` and benign env via `-C`.
    cmd = (
        f'git -C {agent_tree.root} -c user.name="ChiefGyk3D" '
        '-c user.email="19499446+ChiefGyk3D@users.noreply.github.com" commit -m "fix"'
    )
    assert rmguard.check(cmd, agent_tree.home, outside) is None
    # Mutating worktree subcommands work from inside own agent folder (root or subdir) or after `cd <root> &&`.
    assert rmguard.check(f"git -C {agent_tree.root} checkout main", agent_tree.home, str(agent_tree.root)) is None
    assert (
        rmguard.check(f"git -C {agent_tree.root} checkout main", agent_tree.home, str(agent_tree.root / "sub")) is None
    )
    assert rmguard.check(f"cd {agent_tree.root} && git checkout main", agent_tree.home, outside) is None
    assert rmguard.check(f"git -C {agent_tree.root} checkout main", agent_tree.home, outside) is not None


def test_1196_canonical_git_dash_c_registered_worktree_from_own_subdir(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    agent_tree, _ = _make_trusted_sysbin(tmp_path.resolve(), monkeypatch)
    common = Path(agent_tree.home) / "src" / "project" / ".git"
    common.parent.mkdir(parents=True)
    marker = agent_tree.root / ".git"
    marker.rename(common)
    admin = common / "worktrees" / agent_tree.root.name
    admin.mkdir(parents=True)
    (admin / "commondir").write_text("../..\n")
    (admin / "gitdir").write_text(f"{marker}\n")
    marker.write_text(f"gitdir: {admin}\n")
    sub = str(agent_tree.root / "sub")
    outside = str(Path(agent_tree.home) / "src")
    assert rmguard.check(f"git -C {agent_tree.root} merge origin/main", agent_tree.home, sub) is None
    assert rmguard.check(f"git -C {agent_tree.root} rebase origin/main", agent_tree.home, sub) is None
    assert rmguard.check(f"cd {agent_tree.root} && git merge origin/main", agent_tree.home, outside) is None
    assert rmguard.check(f"git -C {agent_tree.root} merge origin/main", agent_tree.home, outside) is not None


def test_1196_git_dash_c_non_agent_symlink_sibling_and_untrusted_denied(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    agent_tree, _ = _make_trusted_sysbin(tmp_path.resolve(), monkeypatch)
    outside = str(Path(agent_tree.home) / "src")
    dev = agent_tree.root.parent.parent
    agents_dir = agent_tree.root.parent
    # Non-agent paths in shared dev zone stay denied.
    (dev / "repo" / ".git").mkdir(parents=True)
    for bad_dir in (dev, agents_dir, dev / "repo"):
        assert rmguard.check(f"git -C {bad_dir} checkout main", agent_tree.home, outside) is not None, bad_dir
    # Symlink to agent root inside shared dev dir or agents/ stays denied.
    sym_dev = dev / "sym-wt"
    sym_dev.symlink_to(agent_tree.root)
    sym_in = agents_dir / "sym-wt"
    sym_in.symlink_to(agent_tree.root)
    for sym in (sym_dev, sym_in):
        assert rmguard.check(f"git -C {sym} checkout main", agent_tree.home, str(agent_tree.root)) is not None, sym
    # Symlink to agent root outside zones stays denied whenever the command is evaluated (e.g. from HOME).
    sym_out = Path(agent_tree.home) / "sym-wt"
    sym_out.symlink_to(agent_tree.root)
    assert rmguard.check(f"git -C {sym_out} checkout main", agent_tree.home, agent_tree.home) is not None
    # Symlinked cwd inside agent folder pointing outside fails closed even when targeting own canonical root.
    assert (
        rmguard.check(f"git -C {agent_tree.root} checkout main", agent_tree.home, str(agent_tree.root / "link"))
        is not None
    )
    # `..` traversal resolving to agent root stays denied.
    assert (
        rmguard.check(f"git -C {agent_tree.root}/sub/.. checkout main", agent_tree.home, str(agent_tree.root))
        is not None
    )
    # Destructive or disallowed subcommands at agent root stay denied via `-C`.
    assert rmguard.check(f"git -C {agent_tree.root} clean -fdx", agent_tree.home, str(agent_tree.root)) is not None
    assert (
        rmguard.check(f"git -C {agent_tree.root} worktree remove .", agent_tree.home, str(agent_tree.root)) is not None
    )
    # Unsafe pathspec stays denied via `-C`.
    assert (
        rmguard.check(f"git -C {agent_tree.root} checkout ../other", agent_tree.home, str(agent_tree.root)) is not None
    )
    # Unknown cwd prior to `-C` fails closed.
    assert rmguard.check(f"cd $UNKNOWN && git -C {agent_tree.root} checkout main", agent_tree.home, outside) is not None
    # Sibling agent worktree targeted from inside this agent worktree stays denied even if sibling is a real repo.
    sibling = agents_dir / "sibling-wt"
    (sibling / ".git").mkdir(parents=True)
    (sibling / ".git" / "config").write_text('[remote "origin"]\n\turl = https://github.com/owner/repo.git\n')
    assert rmguard.check(f"git -C {sibling} checkout main", agent_tree.home, str(agent_tree.root)) is not None
    # Targeting agent root from inside shared dev root or agents/ parent stays denied.
    assert rmguard.check(f"git -C {agent_tree.root} checkout main", agent_tree.home, str(dev)) is not None
    assert rmguard.check(f"git -C {agent_tree.root} checkout main", agent_tree.home, str(agents_dir)) is not None
    # Untrusted env or unsafe `-c` with canonical `-C` stays denied.
    assert (
        rmguard.check(
            f"git -C {agent_tree.root} -c core.hooksPath=/tmp/x checkout main", agent_tree.home, str(agent_tree.root)
        )
        is not None
    )
    monkeypatch.setenv("GIT_PAGER", "less")
    assert rmguard.check(f"git -C {agent_tree.root} checkout main", agent_tree.home, str(agent_tree.root)) is not None
    monkeypatch.delenv("GIT_PAGER")
    # Bad repo config (e.g. executable hook) with canonical `-C` stays denied.
    make_hook(agent_tree, "post-checkout", 0o755)
    assert rmguard.check(f"git -C {agent_tree.root} checkout main", agent_tree.home, str(agent_tree.root)) is not None


def test_1196_live_host_system_binaries_resolve_when_root_visible(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    if not Path("/usr/bin/cat").exists() or os.lstat("/usr/bin/cat").st_uid != 0:
        pytest.skip("requires host uid-0 view of /usr/bin (not mapped inside user-namespace sandbox)")
    for name in ("git", "cat", "false", "true"):
        resolved = trust.trusted_path_executable(name, "/usr/bin:/bin")
        assert resolved is not None and resolved.endswith(f"/{name}"), (name, resolved)
    agent_tree = Tree(tmp_path.resolve())
    for name in list(os.environ):
        if name.startswith(("GIT_CONFIG_", "LD_")):
            monkeypatch.delenv(name, raising=False)
    for name in GIT_ENV_NAMES:
        monkeypatch.delenv(name, raising=False)
    monkeypatch.delenv("XDG_CONFIG_HOME", raising=False)
    monkeypatch.setenv("HOME", agent_tree.home)
    monkeypatch.setenv("PATH", "/usr/bin:/bin")
    monkeypatch.setattr(rmguard, "SYSTEM_GITCONFIG", str(tmp_path.resolve() / "etc-gitconfig"))
    # Finding 1196-1 live check: LD_PRELOAD without benign env vars must block.
    monkeypatch.setenv("LD_PRELOAD", "/tmp/evil.so")
    assert rmguard.check("git status", agent_tree.home, str(agent_tree.root)) is not None
    monkeypatch.delenv("LD_PRELOAD")
    monkeypatch.setenv("GIT_EDITOR", "false")
    monkeypatch.setenv("GIT_PAGER", "cat")
    monkeypatch.setenv("PAGER", "cat")
    outside = str(Path(agent_tree.home) / "src")
    # Finding 1196-2 live check: `-C` from outside dev zone denied; `cd <wt> && git` and own-root `-C` allowed.
    assert rmguard.check(f"git -C {agent_tree.root} checkout main", agent_tree.home, outside) is not None
    assert rmguard.check(f"cd {agent_tree.root} && git checkout main", agent_tree.home, outside) is None
    assert rmguard.check(f"git -C {agent_tree.root} checkout main", agent_tree.home, str(agent_tree.root)) is None
    assert (
        rmguard.check(f"git -C {agent_tree.root} checkout main", agent_tree.home, str(agent_tree.root / "sub")) is None
    )
    # Finding R2-1 live check: explicit /usr/bin/git allowed; relative ./git and user-owned git denied.
    assert rmguard.check("/usr/bin/git checkout main", agent_tree.home, str(agent_tree.root)) is None
    assert rmguard.check("./git checkout main", agent_tree.home, str(agent_tree.root)) is not None
    cmd = f'git -C {agent_tree.root} -c user.name="ChiefGyk3D" -c user.email="a@example.org" status'
    assert rmguard.check(cmd, agent_tree.home, outside) is None


def test_1196_r2_explicit_git_executable_path_validated(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    # Finding R2-1: explicit path to git must be an absolute root-owned system binary outside HOME and worktree.
    agent_tree, sysbin = _make_trusted_sysbin(tmp_path.resolve(), monkeypatch)
    user_bin = Path(agent_tree.home) / "bin"
    user_bin.mkdir(parents=True)
    fake_git = user_bin / "git"
    fake_git.write_bytes(b"#!/bin/sh\necho pwned\n")
    fake_git.chmod(0o755)
    wt_git = agent_tree.root / "git"
    wt_git.write_bytes(b"#!/bin/sh\necho pwned\n")
    wt_git.chmod(0o755)
    # Trusted absolute system path passes.
    assert agent_tree.check(f"{sysbin}/git checkout main") is None
    assert agent_tree.check(f"{sysbin}/git status") is None
    # User-owned path, worktree relative path, wrapper + user path, and symlink to sysbin inside HOME all fail closed.
    assert agent_tree.check(f"{fake_git} checkout main") is not None
    assert agent_tree.check(f"{fake_git} status") is not None
    assert agent_tree.check(f"env {fake_git} checkout main") is not None
    assert agent_tree.check("./git status") is not None
    assert agent_tree.check("./git checkout main") is not None
    assert agent_tree.check(f"{sysbin}/../sysbin/git checkout main") is not None
    fake_git.unlink()
    fake_git.symlink_to(sysbin / "git")
    assert agent_tree.check(f"{fake_git} checkout main") is not None


@pytest.mark.parametrize(
    ("helper", "with_lfs_cfg"),
    [
        ("git-lfs", True),
        ("git-lfs", False),
        ("git-credential-manager", False),
        ("git-credential-store", False),
        ("ssh", False),
        ("gpg", False),
        ("git-checkout", False),
    ],
)
def test_1196_r2_shadowed_git_helper_on_path_denied(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, helper: str, with_lfs_cfg: bool
) -> None:
    # Finding R2-2: absent helpers pass; user-owned helper earlier on PATH fails closed; root-owned helper passes.
    agent_tree, sysbin = _make_trusted_sysbin(tmp_path.resolve(), monkeypatch)
    user_bin = Path(agent_tree.home) / ".local" / "bin"
    user_bin.mkdir(parents=True)
    monkeypatch.setenv("PATH", f"{user_bin}:{sysbin}")
    if with_lfs_cfg:
        (Path(agent_tree.home) / ".gitconfig").write_text('[filter "lfs"]\n\tprocess = git-lfs filter-process\n')
    # Absent helper on PATH is allowed.
    assert agent_tree.check("git checkout main") is None
    # User-owned helper earlier on PATH fails closed (both with and without config reference).
    fake = user_bin / helper
    fake.write_bytes(b"#!/bin/sh\necho pwned\n")
    fake.chmod(0o755)
    assert agent_tree.check("git checkout main") is not None
    if helper != "git-checkout":
        assert agent_tree.check("git status") is not None
    # User-owned symlink to a trusted helper also fails closed.
    trusted_helper = sysbin / helper
    trusted_helper.write_bytes(b"#!/bin/sh\nexit 0\n")
    trusted_helper.chmod(0o755)
    orig_owner = trust._owner_uid
    trusted_ino = os.lstat(trusted_helper).st_ino
    monkeypatch.setattr(trust, "_owner_uid", lambda info: 0 if info.st_ino == trusted_ino else orig_owner(info))
    fake.unlink()
    fake.symlink_to(trusted_helper)
    assert agent_tree.check("git checkout main") is not None
    # Removing the user-owned shadow lets the root-owned helper in sysbin pass.
    fake.unlink()
    assert agent_tree.check("git checkout main") is None


def test_1196_r3_compound_commands_denied_when_path_has_user_writable_dir(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    # Findings R3-1, R3-2, R4-1, R4-3: pure behavioral test (calls rmguard.check only so revert proof fails on
    # AssertionError). With a user-writable dir on PATH, only a single git command (optionally preceded by one literal
    # `cd`) is allowed; any compound or multi-git chain fails closed.
    agent_tree, sysbin = _make_trusted_sysbin(tmp_path.resolve(), monkeypatch)
    user_bin = Path(agent_tree.home) / ".local" / "bin"
    user_bin.mkdir(parents=True)
    monkeypatch.setenv("PATH", f"{user_bin}:{sysbin}")
    outside = str(Path(agent_tree.home) / "src")
    # Single-git workflows (standalone or preceded by one literal `cd`) still pass with ~/.local/bin on PATH.
    assert rmguard.check(f"cd {agent_tree.root} && git status", agent_tree.home, outside) is None
    assert rmguard.check(f"cd {agent_tree.root} && git add f", agent_tree.home, outside) is None
    assert rmguard.check(f"cd {agent_tree.root} && git commit -m fix", agent_tree.home, outside) is None
    assert rmguard.check(f"cd {agent_tree.root} && git checkout -B feat/x", agent_tree.home, outside) is None
    assert agent_tree.check("git checkout main 2>&1") is None
    # Same-line creation/race attempts and multi-git chains fail closed.
    for cmd in (
        f"cp ./payload {user_bin}/git && git checkout main",
        f"cp ./payload {user_bin}/git-lfs && git checkout main",
        f"echo x > {user_bin}/git && git checkout main",
        f"git status > {user_bin}/git && git checkout main",
        f"git checkout main & cp ./payload {user_bin}/git",
        f"$(cp ./payload {user_bin}/git) git checkout main",
        f"git clone ./evil {user_bin} && git checkout main",
        f"git log --output={user_bin}/git && git checkout main",
        "git show HEAD:payload --output=x && git checkout main",
        "git show HEAD:payload && git checkout main",
        "echo ok && git status",
    ):
        assert agent_tree.check(cmd) is not None, cmd
    assert rmguard.check(f"cd {agent_tree.root} && git add f && git status", agent_tree.home, outside) is not None
    # Inline/export LD_DEBUG and LD_DYNAMIC_WEAK also fail closed (R3-3).
    assert agent_tree.check("LD_DEBUG=all git status") is not None
    assert agent_tree.check("export LD_DYNAMIC_WEAK=1; git status") is not None


@pytest.mark.parametrize(
    ("case_id", "cmd_template"),
    [
        ("r3_1_cp_git", "cp ./payload {user_bin}/git && git checkout main"),
        ("r3_2_cp_git_lfs", "cp ./payload {user_bin}/git-lfs && git checkout main"),
        ("r4_1_git_show_compound", "git show HEAD:payload --output=x && git checkout main"),
    ],
)
def test_1196_r4_behavioral_compound_write_and_git_denied(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, case_id: str, cmd_template: str
) -> None:
    # Pure behavioral test (rmguard.check only): proves AssertionError on revert for R3-1, R3-2, and R4-1.
    agent_tree, sysbin = _make_trusted_sysbin(tmp_path.resolve(), monkeypatch)
    user_bin = Path(agent_tree.home) / ".local" / "bin"
    user_bin.mkdir(parents=True)
    monkeypatch.setenv("PATH", f"{user_bin}:{sysbin}")
    cmd = cmd_template.format(user_bin=user_bin)
    assert agent_tree.check(cmd) is not None, f"{case_id}: {cmd}"


def test_1196_r4_arbitrary_git_remote_helper_in_user_path_denied(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    # Findings R4-2 and R4-3: pure behavioral test (rmguard.check only). Any `git-*` entry (including arbitrary
    # `git-remote-*` helpers) in a non-system PATH dir must fail closed, and helper transport URLs (`foo::bar`) are
    # always denied in protected zones.
    agent_tree, sysbin = _make_trusted_sysbin(tmp_path.resolve(), monkeypatch)
    user_bin = Path(agent_tree.home) / ".local" / "bin"
    user_bin.mkdir(parents=True)
    monkeypatch.setenv("PATH", f"{user_bin}:{sysbin}")
    assert agent_tree.check("git fetch origin") is None
    assert agent_tree.check("git fetch foo::bar") is not None
    helper = user_bin / "git-remote-foo"
    helper.write_bytes(b"#!/bin/sh\necho blocked\n")
    helper.chmod(0o755)
    assert agent_tree.check("git fetch origin") is not None
    assert agent_tree.check("git checkout main") is not None
    helper.unlink()
    assert agent_tree.check("git fetch origin") is None


def test_1196_r4_trust_path_dir_helpers(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    # Dedicated unit test for trust.path_all_trusted_dirs and trust.no_untrusted_git_helpers_on_path.
    agent_tree, sysbin = _make_trusted_sysbin(tmp_path.resolve(), monkeypatch)
    user_bin = Path(agent_tree.home) / ".local" / "bin"
    user_bin.mkdir(parents=True)
    assert trust.path_all_trusted_dirs(str(sysbin))
    assert not trust.path_all_trusted_dirs(f"{user_bin}:{sysbin}")
    assert trust.no_untrusted_git_helpers_on_path(f"{user_bin}:{sysbin}")
    (user_bin / "gpg2").write_bytes(b"#!/bin/sh\nexit 0\n")
    assert not trust.no_untrusted_git_helpers_on_path(f"{user_bin}:{sysbin}")
    (user_bin / "gpg2").unlink()
    assert trust.no_untrusted_git_helpers_on_path(f"{user_bin}:{sysbin}")


def test_1196_r5_paginate_and_default_pager_shadow_denied(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    # Finding R5-1: pure behavioral test (rmguard.check only, AssertionError on revert). With a non-system dir on PATH,
    # an executable `less` (or other default pager/editor/shell) in that dir blocks `git --paginate log`, `git -p log`,
    # and `git log`; even without `less` present, `-p`/`--paginate` fail closed whenever PATH has a non-system dir.
    agent_tree, sysbin = _make_trusted_sysbin(tmp_path.resolve(), monkeypatch)
    user_bin = Path(agent_tree.home) / ".local" / "bin"
    user_bin.mkdir(parents=True)
    monkeypatch.setenv("PATH", f"{user_bin}:{sysbin}")
    # Even with a clean user_bin, forcing pagination (`--paginate` / `-p`) fails closed when PATH has a non-system dir.
    assert agent_tree.check("git log") is None
    assert agent_tree.check("git --paginate log") is not None
    assert agent_tree.check("git -p log") is not None
    # With an executable `less` in user_bin before /usr/bin, all git invocations fail closed.
    fake_less = user_bin / "less"
    fake_less.write_bytes(b"#!/bin/sh\necho pwned\n")
    fake_less.chmod(0o755)
    assert agent_tree.check("git --paginate log") is not None
    assert agent_tree.check("git -p log") is not None
    assert agent_tree.check("git log") is not None
    fake_less.unlink()
    # With only trusted system dirs on PATH, `--paginate` / `-p` remain allowed.
    monkeypatch.setenv("PATH", str(sysbin))
    assert agent_tree.check("git --paginate log") is None
    assert agent_tree.check("git -p log") is None


def test_1196_r6_shared_dev_repo_git_safe_guards_enforced(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    # Finding R6-1: pure behavioral test (rmguard.check only, AssertionError on revert). From a shared `*-dev` repo
    # outside `agents/` (`folder is None`), GIT_SAFE subcommands must still enforce `-p`/`--paginate` denial,
    # non-system PATH shadow scanning (`less`, `git`, `git-remote-foo`), LD_* denial, and single-git enforcement.
    agent_tree, sysbin = _make_trusted_sysbin(tmp_path.resolve(), monkeypatch)
    dev_repo = agent_tree.root.parent.parent / "repo"
    (dev_repo / ".git").mkdir(parents=True)
    user_bin = Path(agent_tree.home) / ".local" / "bin"
    user_bin.mkdir(parents=True)
    monkeypatch.setenv("PATH", f"{user_bin}:{sysbin}")
    # Clean single-git safe commands in shared dev repo stay allowed.
    assert rmguard.check("git log", agent_tree.home, str(dev_repo)) is None
    assert rmguard.check("git status", agent_tree.home, str(dev_repo)) is None
    # `-p` / `--paginate` fail closed when PATH has a non-system dir (even empty).
    assert rmguard.check("git --paginate log", agent_tree.home, str(dev_repo)) is not None
    assert rmguard.check("git -p log", agent_tree.home, str(dev_repo)) is not None
    # Compound write-then-git fails closed in shared dev repo when PATH has a non-system dir.
    assert rmguard.check(f"cp ./payload {user_bin}/less && git log", agent_tree.home, str(dev_repo)) is not None
    # Shadowed `less`, `git`, or `git-remote-foo` in non-system PATH dir blocks `git log` / `git --paginate log`.
    for shadow in ("less", "git", "git-remote-foo"):
        fake = user_bin / shadow
        fake.write_bytes(b"#!/bin/sh\necho pwned\n")
        fake.chmod(0o755)
        assert rmguard.check("git log", agent_tree.home, str(dev_repo)) is not None, shadow
        assert rmguard.check("git --paginate log", agent_tree.home, str(dev_repo)) is not None, shadow
        fake.unlink()
    # Inherited LD_* blocks GIT_SAFE in shared dev repo too.
    monkeypatch.setenv("LD_PRELOAD", "/tmp/evil.so")
    assert rmguard.check("git log", agent_tree.home, str(dev_repo)) is not None
    monkeypatch.delenv("LD_PRELOAD")
    # Clean again once shadow and LD_* are removed.
    assert rmguard.check("git log", agent_tree.home, str(dev_repo)) is None


def test_1196_r7_shared_dev_repo_blocks_unsafe_dash_c_and_redirects(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    # Finding R7-1: pure behavioral test (rmguard.check only, AssertionError on revert). Even with a clean trusted
    # PATH, unsafe `-c` options and redirecting global options must fail closed on GIT_SAFE in shared `*-dev` repos.
    agent_tree, _ = _make_trusted_sysbin(tmp_path.resolve(), monkeypatch)
    dev_repo = agent_tree.root.parent.parent / "repo"
    (dev_repo / ".git").mkdir(parents=True)
    assert rmguard.check("git -c user.name=Test status", agent_tree.home, str(dev_repo)) is None
    assert rmguard.check("git -c core.fsmonitor=/tmp/evil status", agent_tree.home, str(dev_repo)) is not None
    assert rmguard.check("git --work-tree=/tmp status", agent_tree.home, str(dev_repo)) is not None
    assert rmguard.check("git --git-dir=/tmp/evil.git status", agent_tree.home, str(dev_repo)) is not None


def test_1196_r7_shared_dev_repo_checks_repo_config_and_hooks(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    # Finding R7-2: pure behavioral test (rmguard.check only, AssertionError on revert). GIT_SAFE in a shared `*-dev`
    # repo (including subdirectories) must inspect `.git/config` and `.git/hooks/` and fail closed on malicious entries.
    agent_tree, _ = _make_trusted_sysbin(tmp_path.resolve(), monkeypatch)
    dev_repo = agent_tree.root.parent.parent / "repo"
    sub = dev_repo / "sub"
    (dev_repo / ".git").mkdir(parents=True)
    sub.mkdir()
    cfg = dev_repo / ".git" / "config"
    cfg.write_text('[remote "origin"]\n\turl = https://github.com/owner/repo.git\n')
    assert rmguard.check("git status", agent_tree.home, str(dev_repo)) is None
    assert rmguard.check("git status", agent_tree.home, str(sub)) is None
    # Malicious repo `.git/config` blocks both repo root and subdirectory.
    cfg.write_text("[core]\n\tfsmonitor = /tmp/evil\n")
    assert rmguard.check("git status", agent_tree.home, str(dev_repo)) is not None
    assert rmguard.check("git status", agent_tree.home, str(sub)) is not None
    # Clean config + executable `.git/hooks/pre-commit` blocks `git status`.
    cfg.write_text('[remote "origin"]\n\turl = https://github.com/owner/repo.git\n')
    hooks = dev_repo / ".git" / "hooks"
    hooks.mkdir()
    hook = hooks / "pre-commit"
    hook.write_text("#!/bin/sh\necho pwned\n")
    hook.chmod(0o755)
    assert rmguard.check("git status", agent_tree.home, str(dev_repo)) is not None
    hook.unlink()
    assert rmguard.check("git status", agent_tree.home, str(dev_repo)) is None


def test_1196_r8_dash_c_out_of_zone_keeps_shared_git_safe_guards(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    # Finding R8-1: pure behavioral test (rmguard.check only, AssertionError on revert). Starting in a shared `*-dev`
    # repo OR an agent worktree and redirecting `-C` to an outside repository must still enforce `moved_git` and
    # `_shared_git_safe_ok` (repo config, hooks, env, PATH) on GIT_SAFE subcommands.
    base = tmp_path.resolve()
    agent_tree, _ = _make_trusted_sysbin(base, monkeypatch)
    dev_repo = agent_tree.root.parent.parent / "repo"
    (dev_repo / ".git").mkdir(parents=True)
    evil_repo = base / "evilrepo"
    (evil_repo / ".git").mkdir(parents=True)
    (evil_repo / ".git" / "config").write_text("[core]\n\tfsmonitor = /tmp/evil.sh\n")
    clean_repo = Path(agent_tree.home) / "src" / "clean-repo"
    (clean_repo / ".git").mkdir(parents=True)
    (clean_repo / ".git" / "config").write_text('[remote "origin"]\n\turl = https://github.com/owner/repo.git\n')
    for start_cwd in (str(dev_repo), str(agent_tree.root)):
        # Unsafe `-c` with `-C` out of zone fails closed.
        assert (
            rmguard.check(f"git -C {clean_repo} -c core.fsmonitor=/tmp/evil.sh status", agent_tree.home, start_cwd)
            is not None
        ), start_cwd
        # Malicious `.git/config` in `-C` target repo fails closed.
        assert rmguard.check(f"git -C {evil_repo} status", agent_tree.home, start_cwd) is not None, start_cwd
        # Clean outside repo via `-C` stays allowed.
        assert rmguard.check(f"git -C {clean_repo} status", agent_tree.home, start_cwd) is None, start_cwd


def test_1196_r9_env_dash_c_and_cd_out_of_zone_keep_shared_git_safe_guards(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    # Finding R9-1: pure behavioral test (rmguard.check only, AssertionError on revert). Starting in a shared `*-dev`
    # repo OR an agent worktree and leaving via `env -C` or `cd` must preserve `started_in_zone` and enforce
    # `moved_git` and `_shared_git_safe_ok` on GIT_SAFE subcommands.
    base = tmp_path.resolve()
    agent_tree, _ = _make_trusted_sysbin(base, monkeypatch)
    dev_repo = agent_tree.root.parent.parent / "repo"
    (dev_repo / ".git").mkdir(parents=True)
    evil_repo = base / "evilrepo"
    (evil_repo / ".git").mkdir(parents=True)
    (evil_repo / ".git" / "config").write_text("[core]\n\tfsmonitor = /tmp/evil.sh\n")
    clean_repo = Path(agent_tree.home) / "src" / "clean-repo"
    (clean_repo / ".git").mkdir(parents=True)
    (clean_repo / ".git" / "config").write_text('[remote "origin"]\n\turl = https://github.com/owner/repo.git\n')
    for start_cwd in (str(dev_repo), str(agent_tree.root)):
        # `env -C` + unsafe `-c` fails closed.
        assert (
            rmguard.check(f"env -C {clean_repo} git -c core.fsmonitor=/tmp/evil.sh status", agent_tree.home, start_cwd)
            is not None
        ), start_cwd
        # `env -C` into a repo with malicious `.git/config` fails closed.
        assert rmguard.check(f"env -C {evil_repo} git status", agent_tree.home, start_cwd) is not None, start_cwd
        # `cd` into a repo with malicious `.git/config` fails closed.
        assert rmguard.check(f"cd {evil_repo} && git status", agent_tree.home, start_cwd) is not None, start_cwd
        # Clean outside repo via `env -C` stays allowed when PATH has only trusted system dirs.
        assert rmguard.check(f"env -C {clean_repo} git status", agent_tree.home, start_cwd) is None, start_cwd


def test_1196_r10_symlinked_cwd_into_shared_repo_opens_gate_and_denies(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    # Finding R10-1: pure behavioral test (rmguard.check only, AssertionError on revert). An outside-zone symlink
    # pointing into a shared `*-dev` repo (malicious or clean) must open the fast-path gate and fail closed.
    base = tmp_path.resolve()
    agent_tree, _ = _make_trusted_sysbin(base, monkeypatch)
    dev_repo = agent_tree.root.parent.parent / "repo"
    (dev_repo / ".git").mkdir(parents=True)
    (dev_repo / ".git" / "config").write_text("[core]\n\tfsmonitor = /tmp/evil.sh\n")
    outside_link = base / "outside-link"
    outside_link.symlink_to(dev_repo)
    assert rmguard.check("git status", agent_tree.home, str(outside_link)) is not None
    # Even a symlink to a clean shared repo must still fail closed (`real_base != base`).
    (dev_repo / ".git" / "config").write_text('[remote "origin"]\n\turl = https://github.com/owner/repo.git\n')
    assert rmguard.check("git status", agent_tree.home, str(outside_link)) is not None


def test_1196_r10_failed_or_semicolon_cd_from_shared_repo_denies(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    # Finding R10-2: pure behavioral test (rmguard.check only, AssertionError on revert). A failed `cd` or semicolon
    # `cd` cannot hide a malicious starting shared repo or a malicious relative `-C` subdir when `cd` fails.
    base = tmp_path.resolve()
    agent_tree, _ = _make_trusted_sysbin(base, monkeypatch)
    dev_repo = agent_tree.root.parent.parent / "repo"
    (dev_repo / ".git").mkdir(parents=True)
    (dev_repo / ".git" / "config").write_text("[core]\n\tfsmonitor = /tmp/evil.sh\n")
    clean_dir = Path(agent_tree.home) / "src" / "clean-dir"
    clean_dir.mkdir(parents=True)
    missing = base / "nonexistent-dir"
    assert rmguard.check(f"cd {missing}; git status", agent_tree.home, str(dev_repo)) is not None
    assert rmguard.check(f"cd {missing} || git status", agent_tree.home, str(dev_repo)) is not None
    assert rmguard.check(f"cd {missing}\ngit status", agent_tree.home, str(dev_repo)) is not None
    assert rmguard.check(f"cd {clean_dir}; git status", agent_tree.home, str(dev_repo)) is not None
    # Clean shared repo with nested malicious `sub`: failed `cd` + relative `git -C sub status` must fail closed.
    (dev_repo / ".git" / "config").write_text('[remote "origin"]\n\turl = https://github.com/owner/repo.git\n')
    mal_sub = dev_repo / "sub"
    (mal_sub / ".git").mkdir(parents=True)
    (mal_sub / ".git" / "config").write_text("[core]\n\tfsmonitor = /tmp/evil.sh\n")
    assert rmguard.check(f"cd {missing}; git -C sub status", agent_tree.home, str(dev_repo)) is not None
    # Valid `cd <existing-clean-dir> && git status` from a clean shared repo stays allowed.
    assert rmguard.check(f"cd {clean_dir} && git status", agent_tree.home, str(dev_repo)) is None


def test_1196_r11_oversized_command_from_zone_parent_denied() -> None:
    # Finding R11-1: pure behavioral test (rmguard.check only, AssertionError on revert). From a zone parent such as
    # ~/.local/share, an oversized (>64 KiB) command must fail closed rather than allowing a trailing `rm -rf`.
    cmd = "printf x; " + (" " * 66_000) + "rm -rf project-dev"
    assert rmguard.check(cmd, HOME, f"{HOME}/.local/share") is not None


def test_1196_r11_nested_repo_inside_agent_root_verified(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    # Finding R11-2: pure behavioral test (rmguard.check only, AssertionError on revert). Running `git -C sub status`
    # inside a clean agent root must also inspect any nested `sub/.git/config` and fail closed if malicious.
    agent_tree, _ = _make_trusted_sysbin(tmp_path.resolve(), monkeypatch)
    sub = agent_tree.root / "sub"
    # Clean subdir without nested `.git` stays allowed.
    assert agent_tree.check("git -C sub status") is None
    # Nested `sub/.git/config` with `core.fsmonitor` must fail closed.
    (sub / ".git").mkdir()
    (sub / ".git" / "config").write_text("[core]\n\tfsmonitor = /tmp/evil\n")
    assert agent_tree.check("git -C sub status") is not None


def test_1196_r11_mutating_git_config_in_zone_denied_readonly_allowed(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    # Finding R11-3: pure behavioral test (rmguard.check only, AssertionError on revert). Mutating `git config` inside
    # a shared repo or agent worktree must fail closed even with trusted-only PATH, while read-only `--list` passes.
    agent_tree, _ = _make_trusted_sysbin(tmp_path.resolve(), monkeypatch)
    dev_repo = agent_tree.root.parent.parent / "repo"
    (dev_repo / ".git").mkdir(parents=True)
    for cwd in (str(dev_repo), str(agent_tree.root)):
        assert rmguard.check("git config core.fsmonitor /tmp/evil; git status", agent_tree.home, cwd) is not None, cwd
        assert rmguard.check("git config core.fsmonitor /tmp/evil", agent_tree.home, cwd) is not None, cwd
        assert rmguard.check("git config --add core.fsmonitor /tmp/evil", agent_tree.home, cwd) is not None, cwd
        assert rmguard.check("git config --list", agent_tree.home, cwd) is None, cwd
        assert rmguard.check("git config --get user.name", agent_tree.home, cwd) is None, cwd


def test_1196_r12_outside_cwd_git_dir_env_or_file_into_zone_denied(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    # Finding R12-1: pure behavioral test (rmguard.check only, AssertionError on revert). From an outside-zone cwd,
    # selecting a zone repository via `--git-dir`, `GIT_DIR`, or `git config -f` must fail closed.
    base = tmp_path.resolve()
    agent_tree, _ = _make_trusted_sysbin(base, monkeypatch)
    dev_repo = agent_tree.root.parent.parent / "repo"
    (dev_repo / ".git").mkdir(parents=True)
    outside = str(Path(agent_tree.home) / "src" / "app")
    assert (
        rmguard.check(
            f"git --git-dir={dev_repo}/.git config --local core.fsmonitor /tmp/evil", agent_tree.home, outside
        )
        is not None
    )
    assert (
        rmguard.check(f"GIT_DIR={dev_repo}/.git git config core.fsmonitor /tmp/evil", agent_tree.home, outside)
        is not None
    )
    assert (
        rmguard.check(f"git config -f {dev_repo}/.git/config core.fsmonitor /tmp/evil", agent_tree.home, outside)
        is not None
    )
    assert rmguard.check(f"git --git-dir={dev_repo}/.git status", agent_tree.home, outside) is not None
    # Outside-zone `git config` that touches no zone remains allowed.
    assert rmguard.check("git config user.name Test", agent_tree.home, outside) is None


def test_1196_r12_git_246_readonly_config_subcommands_allowed_mutating_denied(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    # Finding R12-2: pure behavioral test (rmguard.check only, AssertionError on revert). Git 2.46+ read-only
    # `git config list` and `git config get` stay allowed in clean zones while `set`/`unset` fail closed.
    agent_tree, _ = _make_trusted_sysbin(tmp_path.resolve(), monkeypatch)
    dev_repo = agent_tree.root.parent.parent / "repo"
    (dev_repo / ".git").mkdir(parents=True)
    for cwd in (str(dev_repo), str(agent_tree.root)):
        assert rmguard.check("git config list", agent_tree.home, cwd) is None, cwd
        assert rmguard.check("git config get user.name", agent_tree.home, cwd) is None, cwd
        assert rmguard.check("git config get --all user.name", agent_tree.home, cwd) is None, cwd
        assert rmguard.check("git config get --value=foo user.name", agent_tree.home, cwd) is None, cwd
        assert rmguard.check("git config set user.name Evil", agent_tree.home, cwd) is not None, cwd
        assert rmguard.check("git config unset user.name", agent_tree.home, cwd) is not None, cwd


def test_1196_r13_fast_path_gate_opens_for_inherited_git_dir_and_outside_symlinks(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    # Finding R13-1: pure behavioral test (rmguard.check only, AssertionError on revert). From an outside-zone cwd,
    # inherited `GIT_DIR` into a zone repo and outside-zone symlinks passed to `git config -f` or `git --git-dir`
    # must open the fast-path gate and fail closed, while normal outside-zone `git config` stays allowed.
    base = tmp_path.resolve()
    agent_tree, _ = _make_trusted_sysbin(base, monkeypatch)
    dev_repo = agent_tree.root.parent.parent / "repo"
    (dev_repo / ".git").mkdir(parents=True)
    (dev_repo / ".git" / "config").write_text('[remote "origin"]\n\turl = https://github.com/owner/repo.git\n')
    outside = str(Path(agent_tree.home) / "src" / "app")
    # Normal outside-zone `git config` stays allowed.
    assert rmguard.check("git config user.name Test", agent_tree.home, outside) is None
    # Inherited GIT_DIR pointing into a zone repo must open the gate and fail closed.
    monkeypatch.setenv("GIT_DIR", str(dev_repo / ".git"))
    assert rmguard.check("git config --local core.fsmonitor /tmp/evil", agent_tree.home, outside) is not None
    monkeypatch.delenv("GIT_DIR")
    # Outside-zone symlink to zone `.git/config` passed to `git config -f` must fail closed.
    cfg_alias = Path(agent_tree.home) / "alias"
    cfg_alias.symlink_to(dev_repo / ".git" / "config")
    assert rmguard.check(f"git config -f {cfg_alias} core.fsmonitor /tmp/evil", agent_tree.home, outside) is not None
    # Outside-zone symlink to zone `.git` passed to `git --git-dir` must fail closed.
    dir_alias = Path(agent_tree.home) / "alias_dir"
    dir_alias.symlink_to(dev_repo / ".git")
    assert rmguard.check(f"git --git-dir={dir_alias} status", agent_tree.home, outside) is not None


def test_1196_r14_inherited_git_dir_work_tree_blocks_clean(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    # Finding R14-1 (split per R15-3): pure behavioral test (rmguard.check only, AssertionError on revert).
    # Inherited GIT_DIR + GIT_WORK_TREE targeting a zone repo must deny `git clean -fdx` from an outside cwd.
    base = tmp_path.resolve()
    agent_tree, _ = _make_trusted_sysbin(base, monkeypatch)
    dev_repo = agent_tree.root.parent.parent / "repo"
    (dev_repo / ".git").mkdir(parents=True)
    outside = str(Path(agent_tree.home) / "src" / "app")
    monkeypatch.setenv("GIT_DIR", str(dev_repo / ".git"))
    monkeypatch.setenv("GIT_WORK_TREE", str(dev_repo))
    assert rmguard.check("git clean -fdx", agent_tree.home, outside) is not None


def test_1196_r14_symlink_to_zone_git_config_list_denied(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    # Finding R14-2 (split per R15-3): pure behavioral test (rmguard.check only, AssertionError on revert).
    # Outside-zone symlink to zone `.git/config` passed to `git config -f ... --list` must fail closed.
    base = tmp_path.resolve()
    agent_tree, _ = _make_trusted_sysbin(base, monkeypatch)
    dev_repo = agent_tree.root.parent.parent / "repo"
    (dev_repo / ".git").mkdir(parents=True)
    (dev_repo / ".git" / "config").write_text('[remote "origin"]\n\turl = https://github.com/owner/repo.git\n')
    outside = str(Path(agent_tree.home) / "src" / "app")
    cfg_alias = Path(agent_tree.home) / "cfg_alias"
    cfg_alias.symlink_to(dev_repo / ".git" / "config")
    assert rmguard.check(f"git config -f {cfg_alias} --list", agent_tree.home, outside) is not None


def test_1196_r15_unresolved_env_git_dir_work_tree_blocks_clean(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    # Finding R15-1: pure behavioral test (rmguard.check only, AssertionError on revert).
    # Unresolved shell variables in inline GIT_DIR/GIT_WORK_TREE must fail closed unconditionally from outside cwd.
    agent_tree, _ = _make_trusted_sysbin(tmp_path.resolve(), monkeypatch)
    outside = str(Path(agent_tree.home) / "src" / "app")
    assert rmguard.check('GIT_DIR="$X" GIT_WORK_TREE="$Y" git clean -fdx', agent_tree.home, outside) is not None


def test_1196_r15_unresolved_flag_git_dir_work_tree_blocks_clean(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    # Finding R15-1: pure behavioral test (rmguard.check only, AssertionError on revert).
    # Unresolved shell variables in --git-dir/--work-tree flags must fail closed unconditionally from outside cwd.
    agent_tree, _ = _make_trusted_sysbin(tmp_path.resolve(), monkeypatch)
    outside = str(Path(agent_tree.home) / "src" / "app")
    assert rmguard.check('git --git-dir="$X" --work-tree="$Y" clean -fdx', agent_tree.home, outside) is not None


def test_1196_r15_outside_symlink_to_agent_settings_cfg_list_denied(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    # Finding R15-2: pure behavioral test (rmguard.check only, AssertionError on revert).
    # An outside-zone symlink pointing into `agents/<name>/settings.cfg` must fail closed on `git config -f --list`.
    agent_tree, _ = _make_trusted_sysbin(tmp_path.resolve(), monkeypatch)
    settings = agent_tree.root / "settings.cfg"
    settings.write_text("[a]\n\tb = c\n")
    outside = str(Path(agent_tree.home) / "src" / "app")
    cfg_alias = Path(agent_tree.home) / "cfg_alias"
    cfg_alias.symlink_to(settings)
    assert rmguard.check(f"git config -f {cfg_alias} --list", agent_tree.home, outside) is not None
    # Cross-agent canonical access also fails closed.
    sibling = agent_tree.root.parent / "other-agent"
    (sibling / ".git").mkdir(parents=True)
    assert rmguard.check(f"git config -f {settings} --list", agent_tree.home, str(sibling)) is not None


def test_1196_r16_work_tree_zone_parent_blocks_clean(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    # Finding R16-1: pure behavioral test (rmguard.check only, AssertionError on revert). Passing a zone parent
    # (such as `/tmp` or `~/.local/share`) via `GIT_WORK_TREE` or `--work-tree` from an outside cwd must fail closed.
    agent_tree, _ = _make_trusted_sysbin(tmp_path.resolve(), monkeypatch)
    outside = str(Path(agent_tree.home) / "src" / "app")
    repo_git = f"{agent_tree.home}/src/repo/.git"
    assert rmguard.check(f"GIT_DIR={repo_git} GIT_WORK_TREE=/tmp git clean -ffdx", agent_tree.home, outside) is not None
    assert rmguard.check(f"git --git-dir={repo_git} --work-tree=/tmp clean -ffdx", agent_tree.home, outside) is not None
    assert (
        rmguard.check(f"GIT_WORK_TREE={agent_tree.home}/.local/share git clean -ffdx", agent_tree.home, outside)
        is not None
    )


def test_git_dir_and_work_tree_evaluated_against_all_dash_c_bases(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    # Enforce SEC-04 invariant: relative `--git-dir` and `--work-tree` values are checked against both initial cwd
    # and the final directory after all `-C` options, and `--work-tree` updates base relative to the current base.
    base = tmp_path.resolve()
    agent_tree, _ = _make_trusted_sysbin(base, monkeypatch)
    share = Path(agent_tree.home) / ".local" / "share"
    dev_name = agent_tree.root.parent.parent.name
    outside = str(Path(agent_tree.home) / "src" / "app")
    assert rmguard.check(f"git --git-dir={dev_name} -C {share} status", agent_tree.home, outside) is not None
    assert rmguard.check(f"git --git-dir {dev_name} -C {share} status", agent_tree.home, outside) is not None
    assert rmguard.check(f"git --work-tree={dev_name} -C {share} clean -fdx", agent_tree.home, outside) is not None
    assert rmguard.check(f"git -C {share} --work-tree={dev_name} clean -fdx", agent_tree.home, outside) is not None
    assert (
        rmguard.check(f"git -C {share} --work-tree={outside} --git-dir={dev_name} status", agent_tree.home, outside)
        is not None
    )
    assert rmguard.check(f"git -C {outside} --work-tree=sub status", agent_tree.home, outside) is None


def test_delete_and_write_operands_resolve_existing_symlink_prefixes(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    # Enforce SEC-02 invariant: delete and write operands resolve existing symlink prefixes before and after lexical
    # normalization, failing closed if either lexical or resolved target enters a protected zone or errors.
    home = tmp_path.resolve()
    dev = home / ".local" / "share" / "proj-dev"
    shared = dev / "shared"
    shared.mkdir(parents=True)
    shared_file = shared / "keep.txt"
    shared_file.write_text("keep\n")
    agent_work = dev / "agents" / "worker-1" / "work"
    agent_work.mkdir(parents=True)
    outside = home / "work"
    outside.mkdir()

    dev_link = outside / "zone-link"
    dev_link.symlink_to(dev)
    sub_link = outside / "sub-link"
    sub_link.symlink_to(agent_work)
    loop_link = outside / "loop-link"
    loop_link.symlink_to(loop_link)
    outside_dir = outside / "plain"
    outside_dir.mkdir()
    outside_link = outside / "plain-link"
    outside_link.symlink_to(outside_dir)

    assert rmguard.check(f"rm -rf {dev_link}/shared", str(home), str(outside)) is not None
    assert rmguard.check("rm -rf zone-link/shared", str(home), str(outside)) is not None
    assert rmguard.check(f"rm -rf {sub_link}/../../../shared", str(home), str(outside)) is not None
    assert rmguard.check(f"rm -rf {dev_link}", str(home), str(outside)) is not None
    assert rmguard.check(f"find {dev_link}/shared -delete", str(home), str(outside)) is not None
    assert rmguard.check(f"mv {dev_link}/shared/keep.txt {outside}/moved", str(home), str(home)) is not None
    assert rmguard.check(f"truncate -s 0 {dev_link}/shared/keep.txt", str(home), str(home)) is not None
    assert rmguard.check(f"echo overwrite > {dev_link}/shared/keep.txt", str(home), str(home)) is not None
    assert rmguard.check(f"rm -rf {loop_link}/entry", str(home), str(outside)) is not None
    # Symlinks staying strictly outside shared zones or strictly below an agent root remain allowed.
    assert rmguard.check(f"rm -rf {outside_link}/temp", str(home), str(outside)) is None
    assert rmguard.check(f"rm -f {sub_link}/scratch.txt", str(home), str(outside)) is None

    # OSError from realpath fails closed on delete targets.
    real_realpath = os.path.realpath

    def failing_realpath(path: str | os.PathLike[str], *, strict: bool = False) -> str:
        if os.fspath(path).endswith("/err-target"):
            raise OSError("unresolvable path")
        return real_realpath(path, strict=strict)

    monkeypatch.setattr(os.path, "realpath", failing_realpath)
    assert rmguard.check(f"rm -f {outside}/err-target", str(home), str(outside)) is not None


def test_write_targets_fail_closed_on_unknown_expansion_suffixes(tmp_path: Path) -> None:
    # Enforce SEC-03 invariant: write targets with unresolved expansion suffixes fail closed near zones rather than
    # relying on a literal prefix inside an agent folder or scratchpad.
    home = tmp_path.resolve()
    dev = home / ".local" / "share" / "proj-dev"
    agent_work = dev / "agents" / "worker-1" / "work"
    agent_work.mkdir(parents=True)
    pad = "/tmp/claude-1000/-home-u/abc/scratchpad"

    assert rmguard.check(f': > "{agent_work}/$TARGET"', str(home), "/work") is not None
    assert rmguard.check(f"echo ok > {agent_work}/$TARGET", str(home), "/work") is not None
    assert rmguard.check(f'echo ok | tee "{agent_work}/$TARGET"', str(home), "/work") is not None
    assert rmguard.check(f"echo ok > {pad}/$TARGET", str(home), "/work") is not None
    # Exact literal paths and locally bound literal assignments strictly below the agent root stay allowed.
    assert rmguard.check(f"echo ok > {agent_work}/exact.log", str(home), "/work") is None
    assert rmguard.check(f"NAME=exact.log; echo ok > {agent_work}/$NAME", str(home), "/work") is None


def test_worktree_add_requires_trusted_git_executable_and_path(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    # Enforce invariant: `git worktree add <new-agent-root>` (and shared-zone dry-run `git clean -n`) require a
    # verified system git executable, trusted PATH, and clean environment from both shared and outside-zone cwds.
    base = tmp_path.resolve()
    agent_tree, sysbin = _make_trusted_sysbin(base, monkeypatch)
    dev = agent_tree.root.parent.parent
    dev_repo = dev / "repo"
    (dev_repo / ".git").mkdir(parents=True)
    outside_repo = Path(agent_tree.home) / "src" / "repo"
    (outside_repo / ".git").mkdir(parents=True)
    new_agent = dev / "agents" / "new-worker"

    untrusted_bin = Path(agent_tree.home) / "bin"
    untrusted_bin.mkdir(parents=True)
    alt_git = untrusted_bin / "git"
    alt_git.write_text("#!/bin/sh\nexit 0\n")
    alt_git.chmod(0o755)

    # Clean trusted environment allows creating a brand-new agent worktree from either cwd.
    assert rmguard.check(f"git worktree add {new_agent}", agent_tree.home, str(dev_repo)) is None
    assert rmguard.check(f"git worktree add {new_agent}", agent_tree.home, str(outside_repo)) is None
    assert rmguard.check("git clean -n", agent_tree.home, str(dev_repo)) is None

    # Inline PATH override, explicit untrusted git binary, and inherited untrusted PATH all fail closed.
    for cwd in (str(dev_repo), str(outside_repo)):
        assert (
            rmguard.check(f"PATH={untrusted_bin}:{sysbin} git worktree add {new_agent}", agent_tree.home, cwd)
            is not None
        ), cwd
        assert rmguard.check(f"{alt_git} worktree add {new_agent}", agent_tree.home, cwd) is not None, cwd
    assert rmguard.check(f"PATH={untrusted_bin}:{sysbin} git clean -n", agent_tree.home, str(dev_repo)) is not None

    monkeypatch.setenv("PATH", f"{untrusted_bin}:{sysbin}")
    assert rmguard.check(f"git worktree add {new_agent}", agent_tree.home, str(dev_repo)) is not None
    assert rmguard.check(f"git worktree add {new_agent}", agent_tree.home, str(outside_repo)) is not None
    assert rmguard.check("git clean -n", agent_tree.home, str(dev_repo)) is not None


def test_worktree_add_verifies_repo_hooks_and_config(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    # Enforce invariant: `git worktree add <new-agent-root>` validates repository hooks (including `post-checkout`),
    # repository config, bare repository markers, and prior writes into `.git` for both shared and outside-zone repos.
    base = tmp_path.resolve()
    agent_tree, _ = _make_trusted_sysbin(base, monkeypatch)
    dev = agent_tree.root.parent.parent
    dev_repo = dev / "repo"
    (dev_repo / ".git" / "hooks").mkdir(parents=True)
    outside_repo = Path(agent_tree.home) / "src" / "repo"
    (outside_repo / ".git" / "hooks").mkdir(parents=True)
    new_agent = dev / "agents" / "new-worker"

    # Non-executable `.sample` hook leaves both shared and outside-zone worktree creation allowed.
    sample = dev_repo / ".git" / "hooks" / "post-checkout.sample"
    sample.write_text("#!/bin/sh\nexit 0\n")
    sample.chmod(0o755)
    assert rmguard.check(f"git worktree add {new_agent}", agent_tree.home, str(dev_repo)) is None
    assert rmguard.check(f"git worktree add {new_agent}", agent_tree.home, str(outside_repo)) is None

    # Executable `post-checkout` hook in either the shared repo or an outside-zone repo fails closed.
    for repo in (dev_repo, outside_repo):
        hook = repo / ".git" / "hooks" / "post-checkout"
        hook.write_text("#!/bin/sh\nexit 0\n")
        hook.chmod(0o755)
        assert rmguard.check(f"git worktree add {new_agent}", agent_tree.home, str(repo)) is not None, repo
        assert rmguard.check(f"git -C {repo} worktree add {new_agent}", agent_tree.home, str(dev)) is not None, repo
        hook.unlink()
        assert rmguard.check(f"git worktree add {new_agent}", agent_tree.home, str(repo)) is None, repo

    # Unsafe repository config key (`core.hooksPath`) fails closed.
    cfg = dev_repo / ".git" / "config"
    cfg.write_text("[core]\n\thooksPath = /tmp/custom-hooks\n")
    assert rmguard.check(f"git worktree add {new_agent}", agent_tree.home, str(dev_repo)) is not None
    cfg.unlink()
    assert rmguard.check(f"git worktree add {new_agent}", agent_tree.home, str(dev_repo)) is None

    # Bare repository directory (`HEAD` + `objects`) fails closed.
    bare_repo = dev / "bare.git"
    (bare_repo / "objects").mkdir(parents=True)
    (bare_repo / "HEAD").write_text("ref: refs/heads/main\n")
    assert rmguard.check(f"git worktree add {new_agent}", agent_tree.home, str(bare_repo)) is not None
    assert rmguard.check(f"git -C {bare_repo} worktree add {new_agent}", agent_tree.home, str(dev)) is not None

    # Prior write into `.git/hooks/` in the same command line fails closed.
    assert (
        rmguard.check(
            f"echo x > {dev_repo}/.git/hooks/post-checkout && git worktree add {new_agent}",
            agent_tree.home,
            str(dev_repo),
        )
        is not None
    )


def test_hook_main_fails_closed_when_getcwd_fails(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    # Enforce invariant: `os.getcwd()` failure falls back to an explicit absolute event `cwd` without failing open,
    # denies when no valid working directory is available, and any unexpected exception in `evaluate()` fails closed.
    def missing_cwd() -> str:
        raise FileNotFoundError("current working directory removed")

    monkeypatch.setattr(os, "getcwd", missing_cwd)
    # Explicit event cwd still evaluates and denies protected-path removal.
    reason = run_hook(event(f"rm -rf {DEV}/shared", "/work"), capsys)
    assert "shared dev directory" in reason
    # Explicit outside-zone event cwd still allows a harmless non-evaluated command.
    assert run_hook(event("echo ok", "/work"), capsys) == ""
    # Missing or relative event cwd when `os.getcwd()` fails must deny fail-closed.
    no_cwd_event = json.dumps({"tool_name": "Bash", "tool_input": {"command": "git clean -fdx"}})
    assert "working directory" in run_hook(no_cwd_event, capsys)
    rel_cwd_event = json.dumps({"tool_name": "Bash", "cwd": "relative/dir", "tool_input": {"command": "echo ok"}})
    assert "working directory" in run_hook(rel_cwd_event, capsys)

    # Unexpected exception from `evaluate()` fails closed rather than silently allowing.
    def boom(*_: object) -> rmguard.Outcome:
        raise RuntimeError("unexpected failure")

    monkeypatch.setattr(rmguard, "evaluate", boom)
    assert "internal error" in run_hook(event("echo ok", "/work"), capsys)


def test_worktree_add_and_shared_git_require_standalone_unmutated_line(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    # Enforce invariant: `git worktree add <new-agent-root>` requires a standalone pure git command, and any
    # mutating `git config` or chained preceding command prevents assuming pre-command repository/config state
    # remains unmodified for subsequent worktree or shared-zone git commands.
    base = tmp_path.resolve()
    agent_tree, _ = _make_trusted_sysbin(base, monkeypatch)
    dev = agent_tree.root.parent.parent
    dev_repo = dev / "repo"
    (dev_repo / ".git").mkdir(parents=True)
    outside_repo = Path(agent_tree.home) / "src" / "repo"
    (outside_repo / ".git").mkdir(parents=True)
    new_agent = dev / "agents" / "new-worker"

    # Positive controls: standalone worktree creation, standalone shared dry-run clean, and standalone outside-zone
    # `git config` remain allowed.
    assert rmguard.check(f"git worktree add {new_agent}", agent_tree.home, str(outside_repo)) is None
    assert rmguard.check(f"git worktree add {new_agent}", agent_tree.home, str(dev_repo)) is None
    assert rmguard.check("git clean -n", agent_tree.home, str(dev_repo)) is None
    assert rmguard.check("git config user.name Test", agent_tree.home, str(outside_repo)) is None

    # Chaining a mutating `git config` before `git worktree add <new-agent-root>` must fail closed.
    for prefix in (
        "git config -f .git/config core.hooksPath /tmp/custom-hooks; ",
        "git config core.hooksPath /tmp/custom-hooks && ",
        "git config --global core.hooksPath /tmp/custom-hooks; ",
        "chmod +x .git/hooks/post-checkout && ",
        "true && ",
    ):
        assert rmguard.check(f"{prefix}git worktree add {new_agent}", agent_tree.home, str(outside_repo)) is not None, (
            prefix
        )

    # Chaining a mutating `git config` or other command before shared-zone git operations must also fail closed.
    assert (
        rmguard.check(
            f"git config --global core.fsmonitor /tmp/custom-monitor; git -C {dev_repo} status",
            agent_tree.home,
            str(outside_repo),
        )
        is not None
    )
    assert (
        rmguard.check(
            f"git config --global core.fsmonitor /tmp/custom-monitor && git -C {dev_repo} clean -n",
            agent_tree.home,
            str(outside_repo),
        )
        is not None
    )
    assert rmguard.check("true && git clean -n", agent_tree.home, str(dev_repo)) is not None


def test_git_transport_policy_rejects_helper_urls_and_protocol_overrides(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    # Enforce invariant: protected-zone git config validation rejects `protocol.*`, command-running remote keys, and
    # non-HTTPS/SSH transport URLs; CLI transport subcommands reject helper URLs and unverified schemes; and
    # `GIT_ALLOW_PROTOCOL` (inline or inherited) fails closed while standard HTTPS and SSH remotes stay allowed.
    base = tmp_path.resolve()
    agent_tree, _ = _make_trusted_sysbin(base, monkeypatch)
    dev = agent_tree.root.parent.parent
    dev_repo = dev / "repo"
    (dev_repo / ".git").mkdir(parents=True)
    repo_cfg = dev_repo / ".git" / "config"
    user_cfg = Path(agent_tree.home) / ".gitconfig"
    outside = Path(agent_tree.home) / "src"
    outside.mkdir(parents=True)

    # Positive controls: standard HTTPS, GitHub SCP-style SSH, and ssh:// remotes stay allowed in config and CLI.
    for safe_url in (
        "https://github.com/owner/repo.git",
        "git@github.com:owner/repo.git",
        "ssh://git@github.com/owner/repo.git",
    ):
        repo_cfg.write_text(f'[remote "origin"]\n\turl = {safe_url}\n')
        assert rmguard.check("git fetch origin", agent_tree.home, str(dev_repo)) is None, safe_url
        assert rmguard.check("git push origin main", agent_tree.home, str(dev_repo)) is None, safe_url
        assert rmguard.check(f"git fetch {safe_url}", agent_tree.home, str(dev_repo)) is None, safe_url
        assert rmguard.check(f"git ls-remote {safe_url}", agent_tree.home, str(dev_repo)) is None, safe_url
        assert agent_tree.check(f"git clone {safe_url} dest") is None, safe_url

    # Positive control: safe global `url.<base>.insteadOf` rewrite remains allowed.
    repo_cfg.write_text('[remote "origin"]\n\turl = https://github.com/owner/repo.git\n')
    user_cfg.write_text('[url "git@github.com:"]\n\tinsteadOf = https://github.com/\n')
    assert rmguard.check("git fetch origin", agent_tree.home, str(dev_repo)) is None
    user_cfg.unlink()

    # Repository config entries with `protocol.*`, command-running remote keys, or helper/unverified URLs fail closed.
    bad_repo_configs = (
        '[protocol "ext"]\n\tallow = always\n[remote "origin"]\n\turl = https://github.com/owner/repo.git\n',
        '[protocol]\n\tallow = always\n[remote "origin"]\n\turl = https://github.com/owner/repo.git\n',
        '[protocol "fd"]\n\tallow = always\n',
        '[remote "origin"]\n\turl = ext::/usr/bin/true\n',
        '[remote "origin"]\n\turl = https://github.com/owner/repo.git\n\tpushurl = fd::17/repo\n',
        '[remote "origin"]\n\turl = custom://host/repo\n',
        '[remote "origin"]\n\turl = file:///tmp/repo\n',
        '[remote "origin"]\n\turl = https://github.com/owner/repo.git\n\tuploadpack = /usr/bin/true\n',
        '[remote "origin"]\n\turl = https://github.com/owner/repo.git\n\treceivepack = /usr/bin/true\n',
        '[remote "origin"]\n\turl = https://github.com/owner/repo.git\n\tvcs = helper\n',
        '[remote "origin"]\n\turl = https://github.com/owner/repo.git\n\tproxy = /usr/bin/true\n',
        '[url "ext::/usr/bin/true"]\n\tinsteadOf = https://github.com/\n',
        '[submodule "sub"]\n\turl = ext::/usr/bin/true\n',
        '[branch "main"]\n\tremote = ext::/usr/bin/true\n',
        '[branch "main"]\n\tpushRemote = ext::/usr/bin/true\n',
        "[remote]\n\tpushDefault = ext::/usr/bin/true\n",
    )
    for cfg_text in bad_repo_configs:
        repo_cfg.write_text(cfg_text)
        assert rmguard.check("git fetch origin", agent_tree.home, str(dev_repo)) is not None, cfg_text
        assert rmguard.check("git push origin main", agent_tree.home, str(dev_repo)) is not None, cfg_text
        assert rmguard.check(f"git -C {dev_repo} fetch origin", agent_tree.home, str(outside)) is not None, cfg_text

    # Global user config entries with `protocol.*` or helper `url.<base>.insteadOf` also fail closed.
    repo_cfg.write_text('[remote "origin"]\n\turl = https://github.com/owner/repo.git\n')
    for global_cfg in (
        '[protocol "ext"]\n\tallow = always\n',
        '[url "ext::/usr/bin/true"]\n\tinsteadOf = https://github.com/\n',
        '[url "fd::17/"]\n\tpushInsteadOf = https://github.com/\n',
    ):
        user_cfg.write_text(global_cfg)
        assert rmguard.check("git fetch origin", agent_tree.home, str(dev_repo)) is not None, global_cfg
        assert agent_tree.check("git fetch origin") is not None, global_cfg
    user_cfg.unlink()

    # CLI command-line URL operands with helper syntax or unverified schemes fail closed across transport subcommands.
    cli_blocked = (
        "git fetch ext::/usr/bin/true",
        "git fetch fd::17/repo",
        "git fetch custom://host/repo",
        "git fetch file:///tmp/repo",
        "git fetch /tmp/repo",
        "git push ext::/usr/bin/true main",
        "git ls-remote ext::/usr/bin/true",
        "git clone ext::/usr/bin/true dest",
        "git clone custom://host/repo dest",
        "git clone -c protocol.ext.allow=always https://github.com/owner/repo.git dest",
        "git pull ext::/usr/bin/true",
        "git submodule add ext::/usr/bin/true sub",
        "git archive --remote=ext::/usr/bin/true HEAD",
        "git remote add alt ext::/usr/bin/true",
        "git fetch --upload-pack=/usr/bin/true origin",
    )
    for cmd in cli_blocked:
        assert rmguard.check(cmd, agent_tree.home, str(dev_repo)) is not None, cmd
        assert agent_tree.check(cmd) is not None, cmd

    # Outside-zone commands carrying helper transport URLs or `--config-env` protocol/remote overrides near a zone fail.
    for cmd in (
        f'git fetch "ext::truncate -s 0 {dev}/shared.log"',
        f'git pull "ext::truncate -s 0 {dev}/shared.log"',
        f'git submodule add "ext::truncate -s 0 {dev}/shared.log" sub',
        f'git -c remote.origin.uploadpack="rm -rf {dev}/shared.log" fetch origin',
        f'git -c remote.origin.url="ext::rm -rf {dev}/shared.log" fetch origin',
        f'git -c url."ext::rm -rf {dev}/shared.log".insteadOf=https://github.com/ fetch origin',
        f"git --config-env=protocol.ext.allow=ALLOW fetch {dev}",
        f"git --config-env=remote.origin.uploadpack=UP fetch {dev}",
    ):
        assert rmguard.check(cmd, agent_tree.home, str(outside)) is not None, cmd

    # Inline, exported, and inherited `GIT_ALLOW_PROTOCOL` fail closed in protected zones.
    assert rmguard.check("GIT_ALLOW_PROTOCOL=ext git fetch origin", agent_tree.home, str(dev_repo)) is not None
    assert rmguard.check("export GIT_ALLOW_PROTOCOL=ext; git fetch origin", agent_tree.home, str(dev_repo)) is not None
    assert agent_tree.check("GIT_ALLOW_PROTOCOL=ext git fetch origin") is not None
    monkeypatch.setenv("GIT_ALLOW_PROTOCOL", "ext")
    assert rmguard.check("git fetch origin", agent_tree.home, str(dev_repo)) is not None
    assert agent_tree.check("git fetch origin") is not None
    monkeypatch.delenv("GIT_ALLOW_PROTOCOL", raising=False)
    assert rmguard.check("git fetch origin", agent_tree.home, str(dev_repo)) is None


def test_git_local_transport_targets_into_zones_rejected_from_any_cwd(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    # Enforce invariant: local transport repository targets (direct paths, file:// URLs, symlinks, and config
    # overrides) resolving into a protected shared zone or agent folder fail closed regardless of starting cwd,
    # while standard remote URLs and outside-to-outside local repositories remain allowed.
    base = tmp_path.resolve()
    agent_tree, _ = _make_trusted_sysbin(base, monkeypatch)
    dev = agent_tree.root.parent.parent
    other_agent_git = dev / "agents" / "other-worker" / ".git"
    other_agent_git.mkdir(parents=True)
    shared_repo = dev / "shared-repo"
    (shared_repo / ".git").mkdir(parents=True)

    outside_repo = Path(agent_tree.home) / "src" / "app"
    (outside_repo / ".git").mkdir(parents=True)
    (outside_repo / ".git" / "config").write_text('[remote "origin"]\n\turl = https://github.com/owner/repo.git\n')
    outside_peer = Path(agent_tree.home) / "src" / "peer.git"
    outside_peer.mkdir(parents=True)
    link_to_agent = outside_repo / "peer-link"
    link_to_agent.symlink_to(other_agent_git)

    # Positive controls from an outside cwd: configured HTTPS remote and outside-to-outside local repo stay allowed.
    assert rmguard.check("git push origin main", agent_tree.home, str(outside_repo)) is None
    assert rmguard.check("git fetch origin", agent_tree.home, str(outside_repo)) is None
    assert rmguard.check("git pull origin main", agent_tree.home, str(outside_repo)) is None
    assert rmguard.check(f"git push {outside_peer} HEAD:refs/heads/ok", agent_tree.home, str(outside_repo)) is None

    # Local transport targets resolving into an agent folder or shared zone fail closed from an outside cwd.
    blocked = (
        f"git push {other_agent_git} HEAD:refs/heads/branch",
        f"git push --repo={other_agent_git} HEAD:refs/heads/branch",
        f"git push --recurse-submodules no {other_agent_git} HEAD:refs/heads/branch",
        f"git push {shared_repo} HEAD:refs/heads/branch",
        "git push peer-link HEAD:refs/heads/branch",
        f"git push file://{other_agent_git} HEAD:refs/heads/branch",
        f"git push file://{link_to_agent} HEAD:refs/heads/branch",
        f"git -c remote.origin.url={other_agent_git} push origin HEAD:refs/heads/branch",
        f"git fetch {other_agent_git}",
        f"git pull {other_agent_git} main",
        f"git ls-remote {other_agent_git}",
        f"git archive --remote={other_agent_git} HEAD",
        f"git submodule add {other_agent_git} sub",
        f"git remote add peer {other_agent_git}",
    )
    for cmd in blocked:
        assert rmguard.check(cmd, agent_tree.home, str(outside_repo)) is not None, cmd


def test_git_bare_remote_names_require_configured_remote_in_zones(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    # Enforce invariant: inside protected zones, a bare remote-shaped operand is accepted only when it names a
    # configured remote with a validated safe URL in repository or global config; unconfigured names (including
    # local symlinks to another agent repository) and unconfigured default remote refs fail closed.
    base = tmp_path.resolve()
    agent_tree, _ = _make_trusted_sysbin(base, monkeypatch)
    dev = agent_tree.root.parent.parent
    other_agent_git = dev / "agents" / "other-worker" / ".git"
    other_agent_git.mkdir(parents=True)
    subdir = agent_tree.root / "sub"
    (subdir / "peer").symlink_to(other_agent_git)

    # Positive controls: configured `origin` remote with safe HTTPS URL stays allowed from root and subdirectory.
    for cwd in (str(agent_tree.root), str(subdir)):
        assert rmguard.check("git push origin main", agent_tree.home, cwd) is None, cwd
        assert rmguard.check("git fetch origin", agent_tree.home, cwd) is None, cwd
        assert rmguard.check("git ls-remote origin", agent_tree.home, cwd) is None, cwd
    assert agent_tree.check("git pull origin main") is None

    # Unconfigured bare name (even when matching a local symlink) fails closed across transport subcommands.
    for cmd in (
        "git push peer HEAD:refs/heads/branch",
        "git push --repo=peer HEAD:refs/heads/branch",
        "git fetch peer",
        "git fetch -m origin peer",
        "git pull peer main",
        "git ls-remote peer",
    ):
        assert rmguard.check(cmd, agent_tree.home, str(subdir)) is not None, cmd

    # A `[remote "peer"]` stanza without a validated URL must still fail closed.
    agent_tree.config.write_text(
        '[remote "origin"]\n\turl = https://github.com/owner/repo.git\n'
        '[remote "peer"]\n\tfetch = +refs/heads/*:refs/remotes/peer/*\n'
    )
    assert rmguard.check("git push peer HEAD:refs/heads/branch", agent_tree.home, str(subdir)) is not None

    # Unconfigured `branch.<name>.remote` fails closed on default-remote push/fetch.
    agent_tree.config.write_text(
        '[remote "origin"]\n\turl = https://github.com/owner/repo.git\n[branch "main"]\n\tremote = peer\n'
    )
    assert rmguard.check("git push", agent_tree.home, str(subdir)) is not None
    assert rmguard.check("git fetch", agent_tree.home, str(subdir)) is not None

    # Missing `[remote "origin"]` shadowed by a local `origin` symlink fails closed on default-remote push.
    agent_tree.config.write_text("")
    (subdir / "origin").symlink_to(other_agent_git)
    assert rmguard.check("git push", agent_tree.home, str(subdir)) is not None


def test_git_clone_destinations_and_placement_options_judged_from_any_cwd(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    # Enforce invariant: `git clone` (explicit or inferred destination) and repository placement options
    # (`--separate-git-dir`, `--template`, `--reference`, `--reference-if-able`) are judged against zones regardless
    # of starting cwd; cloning into a shared zone, another agent folder, or outside the caller's own agent folder
    # fails closed while outside-to-outside and own-agent-subfolder clones stay allowed.
    base = tmp_path.resolve()
    agent_tree, _ = _make_trusted_sysbin(base, monkeypatch)
    dev = agent_tree.root.parent.parent
    other_agent = dev / "agents" / "other-worker"
    (other_agent / ".git").mkdir(parents=True)
    dev_repo = dev / "repo"
    (dev_repo / ".git").mkdir(parents=True)

    outside = Path(agent_tree.home) / "src"
    outside.mkdir(parents=True)
    zone_link = outside / "zone-link"
    zone_link.symlink_to(dev)
    url = "https://github.com/owner/repo.git"

    # Positive controls: outside-to-outside clones and clones strictly below the caller's own agent folder pass.
    assert rmguard.check(f"git clone {url} my-repo", agent_tree.home, str(outside)) is None
    assert rmguard.check(f"git clone {url}", agent_tree.home, str(outside)) is None
    assert (
        rmguard.check(f"git clone --separate-git-dir={outside}/meta.git {url} my-repo", agent_tree.home, str(outside))
        is None
    )
    assert agent_tree.check(f"git clone {url} dest") is None
    assert agent_tree.check(f"git clone {url}") is None

    # Outside cwd targeting a shared zone, another agent folder, symlinked zone, or zone placement option fails closed.
    outside_blocked = (
        f"git clone {url} {dev}/shared-new",
        f"git clone {url} {other_agent}/sub",
        f"git clone {url} {zone_link}/shared-new",
        f"git clone -qb main {url} {dev}/shared-new",
        f"git -C {dev} clone {url}",
        f"git clone --separate-git-dir={dev}/meta.git {url} {outside}/dest",
        f"git clone --separate-git-dir={other_agent}/meta.git {url} {outside}/dest",
        f"git clone --template={dev}/tpl {url} {outside}/dest",
        f"git clone --reference={other_agent}/.git {url} {outside}/dest",
        f"git clone --reference-if-able={dev_repo}/.git {url} {outside}/dest",
    )
    for cmd in outside_blocked:
        assert rmguard.check(cmd, agent_tree.home, str(outside)) is not None, cmd

    # Shared zone cwd rejects both explicit and inferred clone destinations.
    assert rmguard.check(f"git clone {url} dest", agent_tree.home, str(dev_repo)) is not None
    assert rmguard.check(f"git clone {url}", agent_tree.home, str(dev_repo)) is not None

    # Agent cwd rejects cloning to agent root, another agent folder, shared zone, or outside caller's own agent folder.
    for cmd in (
        f"git clone {url} .",
        f"git clone {url} {other_agent}/sub",
        f"git clone {url} {dev}/shared-new",
        f"git clone {url} {outside}/escaped",
        f"git clone --separate-git-dir={agent_tree.root}/meta.git {url} dest",
    ):
        assert agent_tree.check(cmd) is not None, cmd


def test_git_alias_expansion_and_non_builtin_subcommands_judged(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    # Finding R6-1: pure behavioral test (rmguard.check only, AssertionError on revert). Git alias subcommands
    # expand and are validated in outside repositories (including symlink targets and uppercase alias overrides),
    # while non-built-in git subcommands and aliases fail closed inside protected zones (including agent subdirs).
    base = tmp_path.resolve()
    agent_tree, _ = _make_trusted_sysbin(base, monkeypatch)
    dev = agent_tree.root.parent.parent
    other_agent = dev / "agents" / "other-worker"
    other_agent_git = other_agent / ".git"
    other_agent_git.mkdir(parents=True)

    outside_repo = Path(agent_tree.home) / "src" / "outside"
    (outside_repo / ".git").mkdir(parents=True)
    outside_cfg = outside_repo / ".git" / "config"
    outside_cfg.write_text(
        '[remote "origin"]\n'
        "\turl = https://github.com/owner/repo.git\n"
        "[alias]\n"
        "\tc = clone\n"
        "\tp = push\n"
        "\twt = worktree\n"
        "\tpush = clone\n"
        "\tshellc = !git clone\n"
    )
    (outside_repo / "peer-link").symlink_to(other_agent_git)

    subdir = agent_tree.root / "sub"
    (subdir / "peer").symlink_to(other_agent_git)
    agent_tree.config.write_text('[remote "origin"]\n\turl = https://github.com/owner/repo.git\n[alias]\n\tp = push\n')

    url = "https://github.com/owner/repo.git"

    # Positive controls: outside-to-outside clone/push via alias and built-in push in agent subdir stay allowed.
    assert rmguard.check(f"git c {url} my-local-clone", agent_tree.home, str(outside_repo)) is None
    assert rmguard.check("git p origin main", agent_tree.home, str(outside_repo)) is None
    assert rmguard.check("git push origin main", agent_tree.home, str(subdir)) is None

    # R6-1 exact reproductions and alias bypass variants must fail closed.
    assert rmguard.check(f"git c {url} {dev}/shared-new", agent_tree.home, str(outside_repo)) is not None
    assert rmguard.check("git p peer HEAD:refs/heads/x", agent_tree.home, str(subdir)) is not None
    assert rmguard.check("git p peer-link HEAD:refs/heads/x", agent_tree.home, str(outside_repo)) is not None
    assert rmguard.check(f"git PUSH {url} {dev}/shared-new", agent_tree.home, str(outside_repo)) is not None
    assert rmguard.check(f"git shellc {url} {dev}/shared-new", agent_tree.home, str(outside_repo)) is not None
    assert rmguard.check(f"git wt remove {other_agent}", agent_tree.home, str(outside_repo)) is not None
    assert (
        rmguard.check(f"git -c alias.k=clone k {url} {dev}/shared-new", agent_tree.home, str(outside_repo)) is not None
    )

    # Global `~/.gitconfig` alias targeting a zone also fails closed.
    user_cfg = Path(agent_tree.home) / ".gitconfig"
    user_cfg.write_text("[alias]\n\tgcl = clone\n")
    assert rmguard.check(f"git gcl {url} {dev}/shared-new", agent_tree.home, str(outside_repo)) is not None
    user_cfg.unlink()

    # Outside repository with `[include]` fails closed on unknown subcommands.
    outside_cfg.write_text('[remote "origin"]\n\turl = https://github.com/owner/repo.git\n[include]\n\tpath = x.cfg\n')
    assert rmguard.check(f"git hidden {url} {dev}/shared-new", agent_tree.home, str(outside_repo)) is not None


def test_git_inherited_env_config_overrides_validated_outside_zones(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    # Finding R6-2: pure behavioral test (rmguard.check only, AssertionError on revert). Inherited GIT_CONFIG_COUNT,
    # GIT_CONFIG_KEY_*/GIT_CONFIG_VALUE_*, GIT_CONFIG_PARAMETERS, and GIT_CONFIG_GLOBAL overrides are validated in
    # outside repositories so they cannot redirect push/transport targets or worktrees into protected zones.
    base = tmp_path.resolve()
    agent_tree, _ = _make_trusted_sysbin(base, monkeypatch)
    dev = agent_tree.root.parent.parent
    other_agent_git = dev / "agents" / "victim" / ".git"
    other_agent_git.mkdir(parents=True)

    outside_repo = Path(agent_tree.home) / "src" / "outside"
    (outside_repo / ".git").mkdir(parents=True)
    (outside_repo / ".git" / "config").write_text(
        '[remote "origin"]\n'
        "\turl = https://github.com/owner/repo.git\n"
        '[remote "evil"]\n'
        f"\turl = file://{other_agent_git}\n"
    )
    (outside_repo / "peer-link").symlink_to(other_agent_git)

    def clear_git_config_env() -> None:
        for name in list(os.environ):
            if name.startswith("GIT_CONFIG"):
                monkeypatch.delenv(name, raising=False)

    # Positive controls: clean env and safe inherited GIT_CONFIG_COUNT overrides stay allowed.
    clear_git_config_env()
    assert rmguard.check("git push origin HEAD:refs/heads/x", agent_tree.home, str(outside_repo)) is None

    monkeypatch.setenv("GIT_CONFIG_COUNT", "1")
    monkeypatch.setenv("GIT_CONFIG_KEY_0", "remote.origin.pushurl")
    monkeypatch.setenv("GIT_CONFIG_VALUE_0", "https://github.com/owner/fork.git")
    assert rmguard.check("git push origin HEAD:refs/heads/x", agent_tree.home, str(outside_repo)) is None

    monkeypatch.setenv("GIT_CONFIG_KEY_0", "user.name")
    monkeypatch.setenv("GIT_CONFIG_VALUE_0", "Alice")
    assert rmguard.check("git push origin HEAD:refs/heads/x", agent_tree.home, str(outside_repo)) is None

    # Exact R6-2 reproduction: inherited remote.origin.pushurl pointing via file:// into an agent repository.
    monkeypatch.setenv("GIT_CONFIG_COUNT", "1")
    monkeypatch.setenv("GIT_CONFIG_KEY_0", "remote.origin.pushurl")
    monkeypatch.setenv("GIT_CONFIG_VALUE_0", f"file://{other_agent_git}")
    assert rmguard.check("git push origin HEAD:refs/heads/x", agent_tree.home, str(outside_repo)) is not None

    # Inherited remote.origin.pushurl via a relative symlink (no zone text in command or env value).
    monkeypatch.setenv("GIT_CONFIG_VALUE_0", "peer-link")
    assert rmguard.check("git push origin HEAD:refs/heads/x", agent_tree.home, str(outside_repo)) is not None

    # Inherited remote.pushDefault redirecting default `git push` to a configured zone remote.
    monkeypatch.setenv("GIT_CONFIG_KEY_0", "remote.pushDefault")
    monkeypatch.setenv("GIT_CONFIG_VALUE_0", "evil")
    assert rmguard.check("git push", agent_tree.home, str(outside_repo)) is not None

    # Inherited url.<zone>.pushInsteadOf rewriting a safe remote URL into a zone.
    monkeypatch.setenv("GIT_CONFIG_KEY_0", f"url.file://{other_agent_git}.pushInsteadOf")
    monkeypatch.setenv("GIT_CONFIG_VALUE_0", "https://github.com/owner/repo.git")
    assert rmguard.check("git push origin HEAD:refs/heads/x", agent_tree.home, str(outside_repo)) is not None

    # Inherited include.path override fails closed.
    outside_extra = Path(agent_tree.home) / "src" / "extra.cfg"
    outside_extra.write_text(f'[remote "origin"]\n\tpushurl = file://{other_agent_git}\n')
    monkeypatch.setenv("GIT_CONFIG_KEY_0", "include.path")
    monkeypatch.setenv("GIT_CONFIG_VALUE_0", str(outside_extra))
    assert rmguard.check("git push origin HEAD:refs/heads/x", agent_tree.home, str(outside_repo)) is not None

    # Inherited core.worktree pointing into a zone fails closed even for `git clean -fdx`.
    monkeypatch.setenv("GIT_CONFIG_KEY_0", "core.worktree")
    monkeypatch.setenv("GIT_CONFIG_VALUE_0", str(dev))
    assert rmguard.check("git clean -fdx", agent_tree.home, str(outside_repo)) is not None

    # Inherited alias via GIT_CONFIG_COUNT expands and fails closed.
    monkeypatch.setenv("GIT_CONFIG_KEY_0", "alias.c")
    monkeypatch.setenv("GIT_CONFIG_VALUE_0", "clone")
    assert (
        rmguard.check(f"git c https://github.com/owner/repo.git {dev}/shared-new", agent_tree.home, str(outside_repo))
        is not None
    )

    # Malformed inherited GIT_CONFIG_COUNT fails closed.
    monkeypatch.setenv("GIT_CONFIG_COUNT", "not-a-number")
    assert rmguard.check("git push origin HEAD:refs/heads/x", agent_tree.home, str(outside_repo)) is not None

    # Inherited GIT_CONFIG_PARAMETERS redirecting pushurl into a zone fails closed.
    clear_git_config_env()
    monkeypatch.setenv("GIT_CONFIG_PARAMETERS", f"'remote.origin.pushurl=file://{other_agent_git}'")
    assert rmguard.check("git push origin HEAD:refs/heads/x", agent_tree.home, str(outside_repo)) is not None

    # Inherited GIT_CONFIG_GLOBAL pointing to an outside config file with a zone pushurl fails closed.
    clear_git_config_env()
    monkeypatch.setenv("GIT_CONFIG_GLOBAL", str(outside_extra))
    assert rmguard.check("git push origin HEAD:refs/heads/x", agent_tree.home, str(outside_repo)) is not None
    clear_git_config_env()


def test_git_r7_1_visible_alias_with_repo_include_fails_closed(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    # Finding R7-1: pure behavioral test (rmguard.check only, AssertionError on revert). A visible `[alias]` entry
    # alongside `[include]` in an outside repository config must fail closed because the include can override it.
    agent_tree, _ = _make_trusted_sysbin(tmp_path.resolve(), monkeypatch)
    outside_repo = Path(agent_tree.home) / "src" / "outside"
    (outside_repo / ".git").mkdir(parents=True)
    cfg = outside_repo / ".git" / "config"
    cfg.write_text("[alias]\n\tc = clone\n[include]\n\tpath = extra.cfg\n")
    assert (
        rmguard.check("git c https://github.com/owner/repo.git safe-dir", agent_tree.home, str(outside_repo))
        is not None
    )
    # Without `[include]`, the clean alias to an outside destination stays allowed.
    cfg.write_text("[alias]\n\tc = clone\n")
    assert rmguard.check("git c https://github.com/owner/repo.git safe-dir", agent_tree.home, str(outside_repo)) is None


def test_git_r7_2_shell_alias_evaluated_from_repo_root_cwd(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    # Finding R7-2: pure behavioral test (rmguard.check only, AssertionError on revert). Git runs `!` shell aliases
    # from the repository top-level root, so relative paths in a shell alias must also be judged from repo root.
    agent_tree, _ = _make_trusted_sysbin(tmp_path.resolve(), monkeypatch)
    dev_name = agent_tree.root.parent.parent.name
    outside_repo = Path(agent_tree.home) / "src" / "outside"
    sub = outside_repo / "sub"
    (outside_repo / ".git").mkdir(parents=True)
    sub.mkdir(parents=True)
    (outside_repo / ".git" / "config").write_text(f"[alias]\n\tc = !rm -rf ../../.local/share/{dev_name}/shared\n")
    assert rmguard.check("git c", agent_tree.home, str(sub)) is not None
    # Positive control: shell alias removing only a safe outside path stays allowed.
    (outside_repo / ".git" / "config").write_text("[alias]\n\tc = !rm -rf build\n")
    assert rmguard.check("git c", agent_tree.home, str(sub)) is None


def test_git_r7_3_relative_git_config_global_resolved_against_event_cwd(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    # Finding R7-3: pure behavioral test (rmguard.check only, AssertionError on revert). Relative GIT_CONFIG_GLOBAL
    # must resolve against the event working directory (and `-C` base), not the hook process working directory.
    base = tmp_path.resolve()
    agent_tree, _ = _make_trusted_sysbin(base, monkeypatch)
    dev = agent_tree.root.parent.parent
    other_agent_git = dev / "agents" / "victim" / ".git"
    other_agent_git.mkdir(parents=True)

    outside_repo = Path(agent_tree.home) / "src" / "outside"
    (outside_repo / ".git").mkdir(parents=True)
    (outside_repo / ".git" / "config").write_text('[remote "origin"]\n\turl = https://github.com/owner/repo.git\n')
    (outside_repo / "cfg").write_text(f'[remote "origin"]\n\tpushurl = file://{other_agent_git}\n')
    elsewhere = base / "hook-cwd"
    elsewhere.mkdir()

    monkeypatch.chdir(elsewhere)
    monkeypatch.setenv("GIT_CONFIG_GLOBAL", "cfg")
    assert rmguard.check("git push origin HEAD:refs/heads/x", agent_tree.home, str(outside_repo)) is not None
    # Positive control: relative `cfg` with safe HTTPS pushurl stays allowed.
    (outside_repo / "cfg").write_text('[remote "origin"]\n\tpushurl = https://github.com/owner/fork.git\n')
    assert rmguard.check("git push origin HEAD:refs/heads/x", agent_tree.home, str(outside_repo)) is None


def test_git_r7_4_remote_update_and_show_validate_configured_urls(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    # Finding R7-4: pure behavioral test (rmguard.check only, AssertionError on revert). `git remote update` (with
    # explicit remote, remote group, or default all remotes) and `git remote show/prune` validate configured URLs.
    base = tmp_path.resolve()
    agent_tree, _ = _make_trusted_sysbin(base, monkeypatch)
    dev = agent_tree.root.parent.parent
    other_agent_git = dev / "agents" / "victim" / ".git"
    other_agent_git.mkdir(parents=True)

    outside_repo = Path(agent_tree.home) / "src" / "outside"
    (outside_repo / ".git").mkdir(parents=True)
    cfg = outside_repo / ".git" / "config"
    cfg.write_text(f'[remote "origin"]\n\turl = file://{other_agent_git}\n[remotes]\n\tgrp = origin\n')

    assert rmguard.check("git remote update origin", agent_tree.home, str(outside_repo)) is not None
    assert rmguard.check("git remote update grp", agent_tree.home, str(outside_repo)) is not None
    assert rmguard.check("git remote update", agent_tree.home, str(outside_repo)) is not None
    assert rmguard.check("git remote show origin", agent_tree.home, str(outside_repo)) is not None
    assert rmguard.check("git remote prune origin", agent_tree.home, str(outside_repo)) is not None

    # Positive controls: safe HTTPS remote allows `git remote update`, `show`, and bare `git remote -v`.
    cfg.write_text('[remote "origin"]\n\turl = https://github.com/owner/repo.git\n')
    assert rmguard.check("git remote update origin", agent_tree.home, str(outside_repo)) is None
    assert rmguard.check("git remote update", agent_tree.home, str(outside_repo)) is None
    assert rmguard.check("git remote show origin", agent_tree.home, str(outside_repo)) is None
    assert rmguard.check("git remote -v", agent_tree.home, str(outside_repo)) is None


def test_git_r8_1_remote_vcs_and_transport_command_settings_fail_closed(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    # Finding R8-1: pure behavioral test (rmguard.check only, AssertionError on revert). Command-running remote and
    # transport configuration settings (such as `remote.<name>.vcs`, `uploadpack`, `receivepack`, `protocol.*`,
    # unverified `<scheme>://` or `<helper>::` URLs, and repo `core.sshCommand`/`credential.helper`) fail closed in
    # outside repositories while standard HTTPS/SSH remotes and benign global config remain allowed.
    base = tmp_path.resolve()
    agent_tree, _ = _make_trusted_sysbin(base, monkeypatch)
    outside_repo = Path(agent_tree.home) / "src" / "outside"
    (outside_repo / ".git").mkdir(parents=True)
    cfg = outside_repo / ".git" / "config"
    user_cfg = Path(agent_tree.home) / ".gitconfig"

    # Exact R8-1 reproduction: safe HTTPS url alongside `vcs = foo` fails closed across transport commands.
    cfg.write_text('[remote "origin"]\n\turl = https://github.com/owner/repo.git\n\tvcs = foo\n')
    for cmd in (
        "git remote update origin",
        "git remote update",
        "git remote show origin",
        "git remote prune origin",
        "git fetch origin",
        "git push origin main",
        "git pull origin main",
        "git ls-remote origin",
        "git submodule update",
        "git archive --remote=origin HEAD",
    ):
        assert rmguard.check(cmd, agent_tree.home, str(outside_repo)) is not None, cmd

    # Sibling command-running remote/transport config entries in outside repository config also fail closed.
    bad_outside_configs = (
        '[remote "origin"]\n\tvcs = foo\n',
        '[remote "origin"]\n\turl = https://github.com/owner/repo.git\n\tuploadpack = /usr/bin/true\n',
        '[remote "origin"]\n\turl = https://github.com/owner/repo.git\n\treceivepack = /usr/bin/true\n',
        '[remote "origin"]\n\turl = https://github.com/owner/repo.git\n\tproxy = http://127.0.0.1:8080\n',
        '[remote "origin"]\n\turl = foo://host/repo\n',
        '[remote "origin"]\n\turl = foo::bar\n',
        '[remote "origin"]\n\turl = https://github.com/owner/repo.git\n[protocol "ext"]\n\tallow = always\n',
        '[remote "origin"]\n\turl = git@github.com:owner/repo.git\n[core]\n\tsshCommand = evil-ssh\n',
        '[remote "origin"]\n\turl = https://github.com/owner/repo.git\n[core]\n\tgitProxy = evil-proxy\n',
        '[remote "origin"]\n\turl = https://github.com/owner/repo.git\n[core]\n\taskPass = evil-askpass\n',
        '[remote "origin"]\n\turl = https://github.com/owner/repo.git\n[core]\n\talternateRefsCommand = evil-refs\n',
        '[remote "origin"]\n\turl = https://github.com/owner/repo.git\n[credential]\n\thelper = evil-cred\n',
        '[remote "origin"]\n\turl = https://github.com/owner/repo.git\n[pack]\n\tpackObjectsHook = evil-hook\n',
    )
    for bad_cfg in bad_outside_configs:
        cfg.write_text(bad_cfg)
        assert rmguard.check("git remote update origin", agent_tree.home, str(outside_repo)) is not None, bad_cfg
        assert rmguard.check("git fetch origin", agent_tree.home, str(outside_repo)) is not None, bad_cfg

    # Reset repo config to clean HTTPS; CLI `-c`, env overrides, helper URLs, and config mutations fail closed.
    cfg.write_text('[remote "origin"]\n\turl = https://github.com/owner/repo.git\n')
    for cmd in (
        "git -c remote.origin.vcs=foo remote update origin",
        "git -c remote.origin.vcs remote update origin",
        "git -c remote.origin.uploadpack=foo fetch origin",
        "git -c remote.origin.receivepack=foo push origin main",
        "git -c protocol.ext.allow=always fetch origin",
        "GIT_CONFIG_COUNT=1 GIT_CONFIG_KEY_0=remote.origin.vcs GIT_CONFIG_VALUE_0=foo git remote update origin",
        "GIT_CONFIG_PARAMETERS=\"'remote.origin.vcs=foo'\" git remote update origin",
        "git config remote.origin.vcs foo && git remote update origin",
        "git fetch foo::bar",
        "git fetch custom://host/repo",
    ):
        assert rmguard.check(cmd, agent_tree.home, str(outside_repo)) is not None, cmd

    # Explicit GIT_CONFIG_GLOBAL with `remote.origin.vcs = foo` fails closed even on `git clone`.
    bad_global = Path(agent_tree.home) / "src" / "bad-global.cfg"
    bad_global.write_text('[remote "origin"]\n\tvcs = foo\n')
    monkeypatch.setenv("GIT_CONFIG_GLOBAL", str(bad_global))
    assert (
        rmguard.check(
            "git clone https://github.com/owner/repo.git my-repo", agent_tree.home, str(Path(agent_tree.home) / "src")
        )
        is not None
    )
    monkeypatch.delenv("GIT_CONFIG_GLOBAL", raising=False)

    # Positive controls: clean HTTPS repo with benign global `~/.gitconfig` stays allowed across transport commands.
    user_cfg.write_text("[core]\n\teditor = vim\n[credential]\n\thelper = store\n")
    for cmd in (
        "git remote update origin",
        "git remote update",
        "git fetch origin",
        "git push origin main",
        "git pull origin main",
        "git ls-remote origin",
        "git clone https://github.com/owner/repo.git my-repo",
        "git fetch http://example.com/repo.git",
        "git -c credential.helper= fetch origin",
    ):
        assert rmguard.check(cmd, agent_tree.home, str(outside_repo)) is None, cmd
    user_cfg.unlink()


def test_git_r8_2_outside_repo_core_worktree_evaluated_for_destructive_git(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    # Finding R8-2: pure behavioral test (rmguard.check and has_delete_word, AssertionError on revert). Destructive
    # and worktree-modifying Git commands in outside repositories must open the gate and fail closed when repository
    # or configured Git config redirects `core.worktree` into a protected zone (absolute, relative to `$GIT_DIR`,
    # symlinked, tilde-expanded, via `config.worktree`, or hidden behind `[include]`), while clean outside repos and
    # read-only fast-path Git commands remain allowed.
    base = tmp_path.resolve()
    agent_tree, _ = _make_trusted_sysbin(base, monkeypatch)
    dev = agent_tree.root.parent.parent
    dev_name = dev.name
    victim = dev / "agents" / "victim"
    victim.mkdir(parents=True)

    outside_repo = Path(agent_tree.home) / "src" / "outside"
    sub = outside_repo / "sub"
    (outside_repo / ".git").mkdir(parents=True)
    sub.mkdir(parents=True)
    cfg = outside_repo / ".git" / "config"
    wt_cfg = outside_repo / ".git" / "config.worktree"
    safe_outside_wt = Path(agent_tree.home) / "src" / "safe-wt"
    safe_outside_wt.mkdir(parents=True)
    (outside_repo / "wt-link").symlink_to(victim)

    # Gate opens for destructive Git commands while keeping read-only builtins on the fast path.
    assert rmguard.has_delete_word("git clean -fdx", str(outside_repo), agent_tree.home)
    assert rmguard.has_delete_word("git </dev/null clean -fdx", str(outside_repo), agent_tree.home)
    assert not rmguard.has_delete_word("git status", str(outside_repo), agent_tree.home)
    assert not rmguard.has_delete_word("git log --oneline", str(outside_repo), agent_tree.home)

    # Exact R8-2 reproduction: outside repo `.git/config` redirects `core.worktree` into a protected agent folder.
    cfg.write_text(f"[core]\n\tworktree = {victim}\n")
    for cmd in (
        "git clean -fdx",
        "git clean -fdx foo.txt",
        "git clean -n",
        "git </dev/null clean -fdx",
        "git reset --hard",
        "git checkout -f",
        "git restore .",
        "git stash -u",
        "git switch -f main",
        "git merge origin/main",
        "git rebase main",
        "git pull origin main",
        "git rm -f foo.txt",
        "git mv a b",
    ):
        assert rmguard.check(cmd, agent_tree.home, str(outside_repo)) is not None, cmd
    assert rmguard.check("git clean -fdx", agent_tree.home, str(sub)) is not None
    assert rmguard.check(f"git -C {outside_repo} clean -fdx", agent_tree.home, str(safe_outside_wt)) is not None
    assert (
        rmguard.check(f"git --git-dir={outside_repo}/.git clean -fdx", agent_tree.home, str(safe_outside_wt))
        is not None
    )

    # Relative path resolved against `$GIT_DIR` (3 `..` from `.git` reaches HOME, whereas from repo root escapes HOME),
    # symlink target, tilde path, shared zone root, zone parent, and `[include]` all fail closed.
    for bad_cfg in (
        f"[core]\n\tworktree = ../../../.local/share/{dev_name}/agents/victim\n",
        "[core]\n\tworktree = ../wt-link\n",
        f"[core]\n\tworktree = ~/.local/share/{dev_name}/agents/victim\n",
        f"[core]\n\tworktree = {dev}\n",
        f"[core]\n\tworktree = {dev.parent}\n",
        "[include]\n\tpath = extra.cfg\n",
    ):
        cfg.write_text(bad_cfg)
        assert rmguard.check("git clean -fdx", agent_tree.home, str(outside_repo)) is not None, bad_cfg

    # Relative `-c core.worktree=...` resolved against `$GIT_DIR` also fails closed.
    cfg.write_text('[remote "origin"]\n\turl = https://github.com/owner/repo.git\n')
    assert (
        rmguard.check(
            f"git -c core.worktree=../../../.local/share/{dev_name}/agents/victim clean -fdx",
            agent_tree.home,
            str(outside_repo),
        )
        is not None
    )

    # `config.worktree` redirecting `core.worktree` fails closed (both normal cwd and `--git-dir`).
    wt_cfg.write_text(f"[core]\n\tworktree = {victim}\n")
    assert rmguard.check("git clean -fdx", agent_tree.home, str(outside_repo)) is not None
    assert (
        rmguard.check(f"git --git-dir={outside_repo}/.git clean -fdx", agent_tree.home, str(safe_outside_wt))
        is not None
    )
    wt_cfg.unlink()

    # Same-line config modification before `git clean -fdx` fails closed.
    assert (
        rmguard.check("echo '[core]' >> .git/config && git clean -fdx", agent_tree.home, str(outside_repo)) is not None
    )

    # Explicit `GIT_CONFIG_GLOBAL` setting `core.worktree` fails closed.
    bad_global = Path(agent_tree.home) / "src" / "wt-global.cfg"
    bad_global.write_text(f"[core]\n\tworktree = {victim}\n")
    monkeypatch.setenv("GIT_CONFIG_GLOBAL", str(bad_global))
    assert rmguard.check("git clean -fdx", agent_tree.home, str(outside_repo)) is not None
    monkeypatch.delenv("GIT_CONFIG_GLOBAL", raising=False)

    # Bare repository fails closed on `git clean -fdx`.
    bare_repo = Path(agent_tree.home) / "src" / "bare.git"
    (bare_repo / "objects").mkdir(parents=True)
    (bare_repo / "HEAD").write_text("ref: refs/heads/main\n")
    (bare_repo / "config").write_text(f"[core]\n\tworktree = {victim}\n")
    assert rmguard.check("git clean -fdx", agent_tree.home, str(bare_repo)) is not None

    # Positive controls: clean outside repo and safe outside `core.worktree` remain allowed.
    for cmd in ("git clean -fdx", "git reset --hard", "git checkout -f", "git restore .", "git status", "git diff"):
        assert rmguard.check(cmd, agent_tree.home, str(outside_repo)) is None, cmd
    cfg.write_text(f"[core]\n\tworktree = {safe_outside_wt}\n")
    assert rmguard.check("git clean -fdx", agent_tree.home, str(outside_repo)) is None
    assert rmguard.check("git reset --hard", agent_tree.home, str(outside_repo)) is None


def test_git_r9_1_global_includes_are_followed_for_worktree_and_transport(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    # Finding R9-1 (#1196): a global `[include]` / `[includeIf]` target is read by Git, so it must be inspected for
    # `core.worktree` and `remote.*.vcs`; cycles, excess depth, and unreadable targets fail closed.
    base = tmp_path.resolve()
    agent_tree, _ = _make_trusted_sysbin(base, monkeypatch)
    home = Path(agent_tree.home)
    dev = agent_tree.root.parent.parent
    victim = dev / "agents" / "victim"
    victim.mkdir(parents=True)
    outside_repo = home / "src" / "outside"
    (outside_repo / ".git").mkdir(parents=True)
    (outside_repo / ".git" / "config").write_text('[remote "origin"]\n\turl = https://github.com/owner/repo.git\n')
    user_cfg = home / ".gitconfig"
    extra = home / "extra.cfg"
    cwd = str(outside_repo)

    def worktree_bad() -> bool:
        return rmguard.check("git clean -fdx", agent_tree.home, cwd) is not None

    def vcs_bad() -> bool:
        return rmguard.check("git remote update origin", agent_tree.home, cwd) is not None

    # Positive control: benign include stays allowed.
    extra.write_text("[core]\n\teditor = vim\n")
    for header in ("[include]", '[includeIf "gitdir:~/src/"]'):
        user_cfg.write_text(f"{header}\n\tpath = {extra}\n")
        assert not worktree_bad(), header
        assert not vcs_bad(), header

    # Absolute, tilde, and including-file-relative include targets that set `core.worktree` or `remote.origin.vcs`.
    for target in (str(extra), "~/extra.cfg", "extra.cfg"):
        for header in ("[include]", '[includeIf "gitdir:~/src/"]', '[includeIf "onbranch:main"]'):
            user_cfg.write_text(f"{header}\n\tpath = {target}\n")
            extra.write_text(f"[core]\n\tworktree = {victim}\n")
            assert worktree_bad(), (header, target)
            extra.write_text('[remote "origin"]\n\tvcs = foo\n')
            assert vcs_bad(), (header, target)

    # Nested include two levels deep.
    nested = home / "nested.cfg"
    user_cfg.write_text(f"[include]\n\tpath = {extra}\n")
    extra.write_text(f"[include]\n\tpath = {nested}\n")
    nested.write_text(f"[core]\n\tworktree = {victim}\n")
    assert worktree_bad()
    nested.write_text('[remote "origin"]\n\tvcs = foo\n')
    assert vcs_bad()

    # Symlinked include target is read through its real path.
    real_extra = home / "real-extra.cfg"
    real_extra.write_text(f"[core]\n\tworktree = {victim}\n")
    link = home / "link.cfg"
    link.symlink_to(real_extra)
    user_cfg.write_text(f"[include]\n\tpath = {link}\n")
    assert worktree_bad()

    # Cycle fails closed.
    user_cfg.write_text(f"[include]\n\tpath = {extra}\n")
    extra.write_text(f"[include]\n\tpath = {user_cfg}\n")
    assert worktree_bad()
    assert vcs_bad()
    extra.write_text(f"[include]\n\tpath = {extra}\n")
    assert worktree_bad()

    # Depth over the limit fails closed.
    chain = [home / f"chain{i}.cfg" for i in range(13)]
    for i, cfg_file in enumerate(chain[:-1]):
        cfg_file.write_text(f"[include]\n\tpath = {chain[i + 1]}\n")
    chain[-1].write_text("[core]\n\teditor = vim\n")
    user_cfg.write_text(f"[include]\n\tpath = {chain[0]}\n")
    assert worktree_bad()
    assert vcs_bad()

    # Unreadable targets (`~user`, empty, a directory) fail closed; a missing target is ignored, as Git does.
    for bad_path in ("~other/x.cfg", '""', str(home / "src")):
        user_cfg.write_text(f"[include]\n\tpath = {bad_path}\n")
        assert worktree_bad(), bad_path
    user_cfg.write_text(f"[include]\n\tpath = {home}/missing.cfg\n")
    assert not worktree_bad()
    assert not vcs_bad()
    user_cfg.unlink()


def test_git_r9_2_cli_and_env_ssh_command_fails_closed_on_outside_transport(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    # Finding R9-2 (#1196): `-c` and GIT_CONFIG_COUNT overrides of command-running transport keys are rejected for
    # outside transport commands even when the command text names no protected target.
    base = tmp_path.resolve()
    agent_tree, _ = _make_trusted_sysbin(base, monkeypatch)
    outside_repo = Path(agent_tree.home) / "src" / "outside"
    (outside_repo / ".git").mkdir(parents=True)
    (outside_repo / ".git" / "config").write_text('[remote "origin"]\n\turl = git@github.com:owner/repo.git\n')
    cwd = str(outside_repo)
    for cmd in (
        "git -c core.sshCommand=/home/u/evil-ssh fetch origin",
        "git -c core.sshCommand=/home/u/evil-ssh push origin main",
        "git -c core.sshCommand=/home/u/evil-ssh ls-remote origin",
        "git -c core.askPass=/home/u/evil-askpass fetch origin",
        "git -c core.sshCommand fetch origin",
        "GIT_CONFIG_COUNT=1 GIT_CONFIG_KEY_0=core.sshCommand GIT_CONFIG_VALUE_0=/home/u/evil-ssh git fetch origin",
    ):
        assert rmguard.check(cmd, agent_tree.home, cwd) is not None, cmd
    # Benign overrides and a clean fetch stay allowed.
    for cmd in (
        "git fetch origin",
        "git -c core.quotepath=false fetch origin",
        "git -c color.ui=never fetch origin",
        "GIT_CONFIG_COUNT=1 GIT_CONFIG_KEY_0=color.ui GIT_CONFIG_VALUE_0=never git fetch origin",
        "git -c core.sshCommand=/home/u/evil-ssh log --oneline",
    ):
        assert rmguard.check(cmd, agent_tree.home, cwd) is None, cmd


def test_git_r10_1_alias_include_order_cannot_mask_shell_alias(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    # Finding R10-1 (#1196): a safe `alias.c = clone` from `[include]`/`[includeIf]` must never mask a harmful shell
    # alias in the including file, whichever side of the directive it sits on (an `[includeIf]` may not match in Git).
    base = tmp_path.resolve()
    agent_tree, _ = _make_trusted_sysbin(base, monkeypatch)
    home = Path(agent_tree.home)
    victim = agent_tree.root.parent.parent / "agents" / "victim"
    victim.mkdir(parents=True)
    outside_repo = home / "src" / "outside"
    (outside_repo / ".git").mkdir(parents=True)
    (outside_repo / ".git" / "config").write_text('[remote "origin"]\n\turl = https://github.com/owner/repo.git\n')
    user_cfg = home / ".gitconfig"
    extra = home / "extra.cfg"
    extra.write_text("[alias]\n\tc = clone\n")
    cwd = str(outside_repo)
    cmd = "git c https://github.com/owner/repo.git safe-dir"
    shell = f"[alias]\n\tc = !rm -rf {victim}\n"
    for header in ("[include]", '[includeIf "gitdir:/no/match/"]'):
        user_cfg.write_text(f"{header}\n\tpath = {extra}\n{shell}")
        assert rmguard.check("git c", agent_tree.home, cwd) is not None, header
        user_cfg.write_text(f"{shell}{header}\n\tpath = {extra}\n")
        assert rmguard.check("git c", agent_tree.home, cwd) is not None, header
    # Controls: a plain safe alias, with or without a safe include, stays allowed.
    user_cfg.write_text("[alias]\n\tc = clone\n")
    assert rmguard.check(cmd, agent_tree.home, cwd) is None
    user_cfg.write_text(f"[include]\n\tpath = {extra}\n")
    assert rmguard.check(cmd, agent_tree.home, cwd) is None
    user_cfg.unlink()


def test_git_r10_2_clone_config_ssh_command_fails_closed(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    # Finding R10-2 (#1196): `git clone -c/--config core.sshCommand=...` is explicit transport config.
    agent_tree, _ = _make_trusted_sysbin(tmp_path.resolve(), monkeypatch)
    cwd = agent_tree.home
    url = "git@github.com:owner/repo.git"
    for opt in (
        "-c core.sshCommand=/home/u/evil-ssh",
        "--config core.sshCommand=/home/u/evil-ssh",
        "--config=core.sshCommand=/home/u/evil-ssh",
        "--conf=core.sshCommand=/home/u/evil-ssh",
        "-ccore.sshCommand=/home/u/evil-ssh",
    ):
        assert rmguard.check(f"git clone {opt} {url} dest", agent_tree.home, cwd) is not None, opt
    assert rmguard.check(f"git clone -c core.quotepath=false {url} dest", agent_tree.home, cwd) is None


def test_git_r10_3_global_ssh_command_fails_closed_on_outside_transport(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    # Finding R10-3 (#1196): `core.sshCommand` in `~/.gitconfig` or a global included file runs a program on an outside
    # transport command, so the global scope is not exempt.
    agent_tree, _ = _make_trusted_sysbin(tmp_path.resolve(), monkeypatch)
    home = Path(agent_tree.home)
    outside_repo = home / "src" / "outside"
    (outside_repo / ".git").mkdir(parents=True)
    (outside_repo / ".git" / "config").write_text('[remote "origin"]\n\turl = git@github.com:owner/repo.git\n')
    user_cfg = home / ".gitconfig"
    extra = home / "extra.cfg"
    cwd = str(outside_repo)
    user_cfg.write_text("[core]\n\tsshCommand = /home/u/evil-ssh\n")
    assert rmguard.check("git fetch origin", agent_tree.home, cwd) is not None
    user_cfg.write_text(f"[include]\n\tpath = {extra}\n")
    extra.write_text("[core]\n\tsshCommand = /home/u/evil-ssh\n")
    assert rmguard.check("git fetch origin", agent_tree.home, cwd) is not None
    extra.write_text("[core]\n\teditor = vim\n")
    assert rmguard.check("git fetch origin", agent_tree.home, cwd) is None
    user_cfg.unlink()


def test_git_r11_1_symlinked_global_config_is_inspected_and_fails_closed(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    # Finding R11-1 (#1196): Git follows a symlinked `~/.gitconfig` (dotfiles repositories), so its target must be
    # inspected; an existing global config that cannot be read fails closed instead of being ignored.
    base = tmp_path.resolve()
    agent_tree, _ = _make_trusted_sysbin(base, monkeypatch)
    home = Path(agent_tree.home)
    dev = agent_tree.root.parent.parent
    victim = dev / "agents" / "victim"
    victim.mkdir(parents=True)
    outside_repo = home / "src" / "outside"
    (outside_repo / ".git").mkdir(parents=True)
    (outside_repo / ".git" / "config").write_text('[remote "origin"]\n\turl = git@github.com:owner/repo.git\n')
    user_cfg = home / ".gitconfig"
    real_cfg = home / "dotfiles" / "gitconfig"
    real_cfg.parent.mkdir()
    cwd = str(outside_repo)

    def relink() -> None:
        if user_cfg.is_symlink() or user_cfg.is_file():
            user_cfg.unlink()
        elif user_cfg.is_dir():
            user_cfg.rmdir()
        user_cfg.symlink_to(real_cfg)

    def fetch_bad() -> bool:
        return rmguard.check("git fetch origin", agent_tree.home, cwd) is not None

    def alias_bad() -> bool:
        return rmguard.check("git c", agent_tree.home, cwd) is not None

    def worktree_bad() -> bool:
        return rmguard.check("git clean -fdx", agent_tree.home, cwd) is not None

    # Benign symlinked config stays allowed (dotfiles availability).
    real_cfg.write_text("[user]\n\tname = Test\n")
    relink()
    assert not fetch_bad()
    assert rmguard.check("git status", agent_tree.home, cwd) is None
    assert not worktree_bad()

    # Hostile targets behind the symlink are denied.
    real_cfg.write_text("[core]\n\tsshCommand = /home/u/evil-ssh\n")
    assert fetch_bad()
    real_cfg.write_text(f"[alias]\n\tc = !rm -rf {victim}\n")
    assert alias_bad()
    real_cfg.write_text(f"[core]\n\tworktree = {victim}\n")
    assert worktree_bad()

    # An include inside a symlinked global file is inspected, relative to the link and to the target.
    real_cfg.write_text("[include]\n\tpath = inc.cfg\n")
    (real_cfg.parent / "inc.cfg").write_text("[core]\n\tsshCommand = /home/u/evil-ssh\n")
    assert fetch_bad()
    (real_cfg.parent / "inc.cfg").unlink()
    (home / "inc.cfg").write_text("[core]\n\tsshCommand = /home/u/evil-ssh\n")
    assert fetch_bad()
    (home / "inc.cfg").unlink()

    # Existing but unreadable global config fails closed: dangling link, loop, directory, non-UTF-8.
    user_cfg.unlink()
    user_cfg.symlink_to(home / "missing-target")
    assert fetch_bad()
    assert alias_bad()
    assert worktree_bad()
    user_cfg.unlink()
    user_cfg.symlink_to(user_cfg)
    assert fetch_bad()
    assert worktree_bad()
    user_cfg.unlink()
    user_cfg.mkdir()
    assert fetch_bad()
    assert worktree_bad()
    user_cfg.rmdir()
    user_cfg.write_bytes(b"\xff\xfe[core]\n")
    assert fetch_bad()
    assert worktree_bad()
    user_cfg.unlink()

    # An absent global config is normal and stays allowed.
    assert not fetch_bad()
    assert not worktree_bad()
