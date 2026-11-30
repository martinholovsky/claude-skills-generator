#!/usr/bin/env bash
# zizmor-gate.sh — BLOCKING local gate for CI configuration (GitHub Actions workflows,
# composite action.yml, dependabot.yml), run from the pre-commit hook.
#
# Why local and not a GitHub Actions job: operator decision 2026-11-28 ("run zizmor
# locally, not on GitHub"); GitHub Actions in the DN repos were also billing-refused at the
# time, so a CI job would not have run at all.
#
#   every commit          offline audits over the whole repo (~0.2 s)
#   CI config staged      ALSO the online audits (impostor-commit, known-vulnerable-actions,
#                         ref-confusion, stale-action-refs, ref-version-mismatch), with the
#                         token of the logged-in `gh` CLI. Those are the audits that catch a
#                         hijacked or fork-only SHA pin, which is exactly when a ref changes.
#
# Fails closed: zizmor missing or not the pinned version → fail; `gh` not logged in while
# CI config is staged → fail. Escape hatches are explicit and printed:
#   ZIZMOR_GATE_OFFLINE=1 git commit ...   skip only the online audits (says so)
#   git commit --no-verify                 skip every hook
# ZIZMOR_OFFLINE (zizmor's own variable) set to anything but empty/0/false is honoured as the
# same request. zizmor reads ZIZMOR_OFFLINE and ZIZMOR_NO_ONLINE_AUDITS itself, so the online
# branch clears both and then checks zizmor's -v log that all five online audits were scheduled:
# before this, an exported ZIZMOR_OFFLINE=true made the gate print "online" while zizmor skipped
# them (sota-shell-scripting rules/03 §3b; measured on zizmor 1.33.1).
#
# Limitation: audits the WORKING TREE, not the staged blob. A partially staged workflow is
# audited as it sits on disk.
#
# Same file in every repo that uses it (dn-platform/scripts/zizmor-gate.sh is the source).
set -euo pipefail

readonly ZIZMOR_VERSION="1.33.1"
readonly INSTALL_HINT="pipx install --force 'zizmor==${ZIZMOR_VERSION}'   (or: uv tool install 'zizmor==${ZIZMOR_VERSION}')"

root="$(git rev-parse --show-toplevel)"
cd "$root"

# Inputs zizmor understands. Nothing to audit is a pass, but it is stated, not silent.
if [[ ! -d .github ]] && ! git ls-files -- 'action.yml' 'action.yaml' '*/action.yml' '*/action.yaml' | grep -q .; then
    echo "zizmor-gate: no .github/ or action.yml in this repo — 0 inputs, nothing to audit"
    exit 0
fi

if ! command -v zizmor >/dev/null 2>&1; then
    echo "zizmor-gate: FAIL — zizmor is not installed. Install: ${INSTALL_HINT}" >&2
    exit 1
fi
have="$(zizmor --version 2>/dev/null | awk '{print $2}')"
if [[ "$have" != "$ZIZMOR_VERSION" ]]; then
    echo "zizmor-gate: FAIL — zizmor ${have:-unknown} found, ${ZIZMOR_VERSION} pinned. Install: ${INSTALL_HINT}" >&2
    exit 1
fi

readonly ONLINE_AUDITS=(impostor-commit known-vulnerable-actions ref-confusion ref-version-mismatch stale-action-refs)

want_offline=0
case "${ZIZMOR_GATE_OFFLINE:-}" in "" | 0 | false) ;; *) want_offline=1 ;; esac
case "${ZIZMOR_OFFLINE:-}" in "" | 0 | false) ;; *) want_offline=1 ;; esac

staged_ci="$(git diff --cached --name-only --diff-filter=ACMR \
    | grep -E '^\.github/|(^|/)action\.ya?ml$|^\.pre-commit-config\.yaml$' || true)"

if [[ -n "$staged_ci" && "$want_offline" == 0 ]]; then
    if ! token="$(gh auth token 2>/dev/null)" || [[ -z "$token" ]]; then
        echo "zizmor-gate: FAIL — CI config is staged and the online audits need a GitHub token," >&2
        echo "  but \`gh auth token\` returned none. Run \`gh auth login\`, or re-run with" >&2
        echo "  ZIZMOR_GATE_OFFLINE=1 to skip ONLY the online audits (impostor commits, vulnerable actions)." >&2
        exit 1
    fi
    echo "zizmor-gate: CI config staged ($(printf '%s\n' "$staged_ci" | wc -l | tr -d ' ') file(s)) — offline + online audits"
    log="$(mktemp)"
    trap 'rm -f -- "$log"' EXIT
    rc=0
    env -u ZIZMOR_OFFLINE -u ZIZMOR_NO_ONLINE_AUDITS GH_TOKEN="$token" \
        zizmor -v --no-progress --format plain . 2>"$log" || rc=$?
    grep -v -E '^[[:space:]]*(DEBUG|TRACE)' "$log" >&2 || true
    missing=()
    for a in "${ONLINE_AUDITS[@]}"; do
        grep -q -E "scheduling ${a}( |$)" "$log" || missing+=("$a")
    done
    if ((${#missing[@]})); then
        echo "zizmor-gate: FAIL — online audits were not scheduled: ${missing[*]}" >&2
        echo "  (zizmor ran with rc=$rc; its debug log did not show them, so the online half did not run)" >&2
        exit 1
    fi
    echo "zizmor-gate: online audits scheduled: ${#ONLINE_AUDITS[@]}/${#ONLINE_AUDITS[@]}"
    exit "$rc"
else
    if [[ -n "$staged_ci" ]]; then
        echo "zizmor-gate: offline requested (ZIZMOR_GATE_OFFLINE or ZIZMOR_OFFLINE) — online audits SKIPPED for staged CI config"
    fi
    zizmor --offline --no-progress --format plain .
fi
