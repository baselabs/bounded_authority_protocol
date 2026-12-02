#!/usr/bin/env bash
set -euo pipefail

cd "$(git rev-parse --show-toplevel)"
export MIX_ENV=test
export GOTOOLCHAIN=local
# These Mix commands run in sequence, so they can work around the build-lock self-wait.
# Remove once the Elixir pin reaches the first stable release with
# elixir-lang/elixir d3f4cc8.
export MIX_OS_CONCURRENCY_LOCK=0

run() {
  printf '\n$' >&2
  printf ' %q' "$@" >&2
  printf '\n' >&2
  "$@"
}

# Put format and package declaration checks before dependency downloads or analysis.
run scripts/toolchain.sh --self-test
pins=$(scripts/toolchain.sh)
declare -A tool
while IFS='=' read -r name value; do
  tool[$name]=$value
done <<< "$pins"
run scripts/toolchain.sh --installed "elixir=${tool[elixir]}" "erlang=${tool[otp]}"
run mix format --check-formatted
run mix run --no-compile --no-deps-check --no-start scripts/check_package_declaration.exs
run mix deps.get --check-locked
run mix deps.unlock --check-unused
run mix credo --strict
run elixir scripts/check_architecture.exs --skip-compiled
run elixir scripts/regen_corpus_digests.exs
run elixir spec/tools/render_derived.exs
run elixir scripts/check_livebooks.exs --source-only

run scripts/toolchain.sh --installed "python=${tool[python]}" "uv=${tool[uv]}"
run scripts/secret_scan.sh
run python3 scripts/test_private_identifier_guard.py
run python3 scripts/check_sdk_publish_tree.py
run scripts/run_formal.sh --source-only
run scripts/toolchain.sh --installed "nodejs=${tool[nodejs]}"
run mix corpus.generators

run scripts/toolchain.sh --installed "ruby=${tool[ruby]}"
work=$(mktemp -d)
trap 'rm -rf -- "$work"' EXIT
cat .github/spec-render/bap-v1-front-matter.md spec/bap-v1.md > "$work/bap-v1.md"
run kramdown-rfc "$work/bap-v1.md" > "$work/bap-v1.xml"
run grep -q '<rfc ' "$work/bap-v1.xml"
run ruby -r cddl -e 'CDDL::Parser.new(File.read("spec/cddl/bap-v1.cddl")); puts "cddl parses"'
run ruby scripts/check_cddl_coherence.rb

run scripts/toolchain.sh --installed "golang=${tool[golang]}" "rust=${tool[rust]}"
run go run github.com/rhysd/actionlint/cmd/actionlint@v1.7.12
(
  cd sdks/go
  unformatted=$(gofmt -l .)
  if [[ -n "$unformatted" ]]; then
    printf 'Unformatted Go files:\n%s\n' "$unformatted" >&2
    exit 1
  fi
  run bash tools/purity_check.sh
  run bash tools/license_check.sh
)
(
  cd sdks/rust
  run cargo fmt --check
  run cargo metadata --locked --format-version 1 > /dev/null
  run bash tools/purity_check.sh
  run bash tools/license_check.sh
)
(
  cd sdks/python
  run uv lock --check
  run uv sync --locked
  run .venv/bin/ruff check src/ tests/ tools/ examples/ candidate/
  run .venv/bin/mypy src/
  run uvx --from pyright==1.1.408 pyright --pythonpath .venv/bin/python
  run .venv/bin/python tools/purity_check.py
  run .venv/bin/python tools/license_check.py
)
