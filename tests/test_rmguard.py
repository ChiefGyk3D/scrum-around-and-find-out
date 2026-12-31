# SPDX-License-Identifier: Apache-2.0
"""The shared-directory deletion guard (#422): the command that did the damage, its cousins, and what stays allowed."""

from __future__ import annotations

import io
import json
import os
import sys
import threading
import time
from pathlib import Path
from typing import Any

import pytest

from safo import bounded, rmguard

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
def test_allowed(command: str, cwd: str) -> None:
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
    assert "[category=event-size]" in answer["permissionDecisionReason"]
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
    assert "[category=event-timeout]" in answer["permissionDecisionReason"]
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
    reason = run_hook(raw, capsys)
    assert "could not be read" in reason and "[category=event-unreadable]" in reason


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
        raise RuntimeError("PRIVATE_INPUT")

    monkeypatch.setattr(rmguard, "check", boom)
    reason = run_hook(event("rm -rf x"), capsys)
    assert "[category=check-error]" in reason and "PRIVATE_INPUT" not in reason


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
    assert "[category=check-timeout]" in run_hook(event("rm -rf x"), capsys)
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
    command = f"TOKEN=abc123secret rm -rf {dev}/*.log ghp_ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789 --password=hunter2"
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


def test_worktree_add_cannot_reset_branch() -> None:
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
        f"git -C /repo worktree add --no-track -b feature {AGENT} origin/main",
        "git worktree add -b feature --no-track agents/new",
    ],
)
def test_worktree_add_agent(command: str) -> None:
    assert rmguard.check(command, HOME, DEV) is None


@pytest.mark.parametrize(
    "args",
    [
        f"remove {AGENT}",
        f"remove --force {AGENT}",
        "prune",
        f"add --force {AGENT}",
        f"add --no-track -b feature --no-track {AGENT}",
        f"add --no-track {AGENT}",
        f"add --no-track --no-track -b feature {AGENT}",
        f"add --no-track=foo -b feature {AGENT}",
        f"add --track -b feature {AGENT}",
        f"add --no-track --unknown {AGENT}",
        f"add --no-track -B feature {AGENT}",
        f"add --no-track -b feature -b other {AGENT}",
        f"add -b --no-track {AGENT}",
        f"add -b feature {AGENT} --no-track",
        f"add --no-track -b $BRANCH {AGENT}",
        f"add --no-track -b feature {AGENT} *",
        f"add --no-track -b feature {AGENT}\0",
        f"add --no-track -b feature {AGENT}/../../logs",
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


@pytest.mark.parametrize("flags", ["", "--no-track -b feature "])
def test_worktree_add_requires_new_unlinked_destination(tmp_path: Path, flags: str) -> None:
    dev = tmp_path / ".local/share/test-dev"
    agents = dev / "agents"
    agents.mkdir(parents=True)
    dest = agents / "new"
    command = f"git worktree add {flags}{dest}"

    def denied() -> bool:
        return rmguard.check(command, str(tmp_path), str(dev)) is not None

    assert not denied()
    dest.mkdir()
    assert denied()
    assert rmguard.check(f"git worktree add --force {dest}", str(tmp_path), str(dev)) is not None
    dest.rmdir()
    dest.symlink_to(tmp_path / "missing")
    assert denied()
    dest.unlink()
    agents.rmdir()
    agents.symlink_to(tmp_path)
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
def test_daybreak_r3_only_trusted_config_may_set_helper(
    tree: Tree, helper: str, monkeypatch: pytest.MonkeyPatch
) -> None:
    # Isolate host runner permissions (for example, writable /usr/local/bin on CI runners)
    # while exercising the real _trusted_path_executable and _trusted_absolute_executable logic.
    real_lstat = os.lstat
    real_access = os.access
    trusted_dirs = {"/", "/usr", "/usr/bin", "/bin", "/usr/local", "/usr/local/bin"}
    trusted_bins = {"/usr/bin/gh", "/usr/local/bin/gh"}

    def fake_lstat(path: str | os.PathLike[str], *args: Any, **kwargs: Any) -> os.stat_result:
        key = os.fspath(path)
        if key in trusted_dirs:
            return os.stat_result((0o040755, 1, 1, 2, 0, 0, 0, 0, 0, 0))
        if key in trusted_bins:
            return os.stat_result((0o100755, 1, 1, 1, 0, 0, 0, 0, 0, 0))
        if key.startswith(("/usr/bin/git-credential-", "/bin/git-credential-")):
            raise FileNotFoundError(key)
        return real_lstat(path, *args, **kwargs)

    def fake_access(path: str | os.PathLike[str], mode: int, *args: Any, **kwargs: Any) -> bool:
        if os.fspath(path) in trusted_bins:
            return True
        return real_access(path, mode, *args, **kwargs)

    monkeypatch.setattr(os, "lstat", fake_lstat)
    monkeypatch.setattr(os, "access", fake_access)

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
