#!/usr/bin/env bash
set -euo pipefail

cd "$(git rev-parse --show-toplevel)"
python3 scripts/covering_parity.py gate

if (( $# > 1 )); then
  echo 'usage: mix quality [BASE_REF]' >&2
  exit 2
fi

base=$(git merge-base HEAD "${1:-origin/main}")
changed=$(mktemp)
trap 'rm -f -- "$changed"' EXIT
git diff --name-only --no-renames -z "$base" -- > "$changed"
git ls-files --others --exclude-standard -z >> "$changed"

declare -A stages=()
tests=()
all_proofs() {
  for stage in source corpus tests conformance mutations profiles package livebooks; do
    stages[$stage]=1
  done
}

while IFS= read -r -d '' path; do
  case "$path" in
    documentation/tutorials/notebooks/*|scripts/check_livebooks.exs)
      stages[source]=1
      stages[livebooks]=1
      ;;
    spec/formal/*|scripts/run_formal.sh)
      stages[formal]=1
      ;;
    documentation/topics/implementers/requirement-map.md)
      stages[source]=1
      stages[formal]=1
      ;;
    test/*_test.exs)
      if [[ -f "$path" ]]; then
        tests+=("$path")
      else
        stages[tests]=1
      fi
      ;;
    sdks/*|priv/conformance/*|conformance/*|spec/*)
      stages[source]=1
      stages[corpus]=1
      stages[conformance]=1
      stages[mutations]=1
      stages[profiles]=1
      stages[package]=1
      ;;
    *.md|*.cheatmd|*.livemd)
      stages[source]=1
      ;;
    *)
      # Build configuration, shared helpers and unknown surfaces can affect every proof.
      all_proofs
      ;;
  esac
done < "$changed"

export MIX_ENV=test BAP_TEST_PROGRESS=1
for stage in source corpus tests conformance mutations profiles package; do
  if [[ ${stages[$stage]:-} == 1 ]]; then
    mix "quality.$stage"
  fi
done
if [[ ${stages[tests]:-} != 1 ]] && (( ${#tests[@]} > 0 )); then
  mix test --seed 42 "${tests[@]}"
fi
if [[ ${stages[livebooks]:-} == 1 ]]; then
  elixir scripts/check_livebooks.exs --local
fi
if [[ ${stages[formal]:-} == 1 ]]; then
  scripts/run_formal.sh --proof-only
fi
