#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/.."
log=$(mktemp)
trap 'rm -f "$log"' EXIT
require_tests() {
  local name
  tee "$log"
  for name in "$@"; do
    if ! grep -Eq "^test $name \.\.\. ok$" "$log"; then
      echo "No passing test matching $name" >&2
      return 1
    fi
  done
}
nice -n 10 cargo test --locked -p agent-tools-fs --features sandbox --test leased "$@" -- --format pretty --color never |
  require_tests host_ignore_configuration_matches_native_in_isolated_process \
    all_tools_use_private_bytes_and_ignore_files_and_stage_every_write \
    stale_preimages_live_grants_and_aliases_refuse_without_ambient_effects \
    dropped_commit_and_cancelled_waiter_keep_actual_io_alive_through_observer
office_tests=(office::tests::bundled_executable_must_be_an_absolute_regular_file
              office::tests::bundled_cli_uses_literal_arguments_and_synchronous_writes)
if [[ $(uname -s) == Darwin ]]; then
  office_tests+=(office::tests::leased_file_path_is_private_and_the_source_stays_unchanged)
fi
nice -n 10 cargo test --locked -p agent-tools-office --lib "$@" -- --format pretty --color never |
  require_tests "${office_tests[@]}"
nice -n 10 cargo test --locked -p agent-sandbox --bin agent-sandbox-launcher --test snapshot_security "$@"
nice -n 10 cargo test --locked -p agent-sandbox --test isolated_spawn "$@" -- --format pretty --color never |
  require_tests owned_pause_stops_private_writes_and_expires_with_the_process
nice -n 10 cargo test --locked -p agent-computer -p agent-tools-computer --lib "$@"
