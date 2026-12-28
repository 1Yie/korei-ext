#!/usr/bin/env bash
# Extension dependency law. Workspace-internal edges are tabled below; the only
# edges allowed INTO the kernel are the contract crates (agent-tool,
# agent-llm-core) — never the engine, never a product.
set -euo pipefail
cd "$(dirname "$0")/.."

# Keep this runnable with the system Bash on macOS as well as Linux.
allowed_dependencies() {
  case "$1" in
    agent-sandbox) echo "" ;;
    agent-code-mode) echo "agent-tool" ;;
    agent-computer) echo "" ;;
    agent-paths) echo "" ;;
    agent-skills) echo "" ;;
    agent-plugin) echo "agent-llm-core agent-paths agent-sandbox" ;;
    agent-capabilities) echo "agent-computer agent-paths agent-sandbox agent-tool" ;;
    agent-tools-fs) echo "agent-capabilities agent-tool" ;;
    agent-tools-web) echo "agent-capabilities agent-llm-core agent-tool" ;;
    agent-tools-shell) echo "agent-capabilities agent-sandbox agent-tool" ;;
    agent-tools-computer) echo "agent-capabilities agent-computer agent-llm-core agent-paths agent-tool" ;;
    agent-tools-office) echo "agent-capabilities agent-sandbox agent-tool agent-tools-shell" ;;
    agent-tools-serena) echo "agent-capabilities agent-sandbox agent-tool" ;;
    *) return 1 ;;
  esac
}
# Kernel crates an extension must never depend on.
KERNEL_FORBIDDEN=" agent-kernel agent-ipc agent-testkit "

meta=$(cargo metadata --locked --no-deps --format-version 1)
jq -e '
  def portable: split("\\") | join("/");
  (.workspace_root | portable) as $root
  | all(.packages[]; (.manifest_path | portable) ==
      ($root + "/crates/" + (.name | ltrimstr("agent-")) + "/Cargo.toml"))
' <<<"$meta" >/dev/null || { echo "FAIL  expected agent-X in crates/X"; exit 1; }
fail=0
while IFS=$'\t' read -r name deps; do
  if ! allowed=$(allowed_dependencies "$name"); then
    echo "FAIL  $name: not in the allowlist in scripts/check-deps.sh"; fail=1; continue
  fi
  for dep in $deps; do
    if [[ " ${allowed} " != *" $dep "* ]]; then
      echo "FAIL  $name -> $dep is not allowed (allowed: ${allowed:-none})"; fail=1
    fi
    if [[ "$KERNEL_FORBIDDEN" == *" $dep "* ]]; then
      echo "FAIL  $name -> $dep: extensions depend on the kernel's contracts only"; fail=1
    fi
  done
done < <(jq -r '
  ([.packages[].name] | unique) as $ws
  | .packages[]
  | [ .name,
      ([ .dependencies[]
         | select(.kind != "dev" and (.name | startswith("agent-")))
         | .name ] | unique | join(" ")) ]
  | @tsv' <<<"$meta")
[[ $fail -eq 0 ]] && echo "extension dependency law: ok"
exit $fail
