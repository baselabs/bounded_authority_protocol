# Generates lib/bounded_authority_protocol/conformance.ex, the pure-data deny set of published
# fixture public keys, from this package's own conformance files.
#
# Usage:
#   mix run --no-start scripts/generate_denied_keys.exs          # check: committed == rebuilt
#   mix run --no-start scripts/generate_denied_keys.exs --write  # regenerate the module
#
# test/conformance/denied_keys_test.exs runs the same comparison in the suite.

Code.require_file("../test_support/denied_keys_census.ex", __DIR__)

alias BoundedAuthorityProtocol.TestSupport.DeniedKeysCensus

rendered = DeniedKeysCensus.render()
target = DeniedKeysCensus.target()
relative = Path.relative_to(target, Path.expand("..", __DIR__))

case System.argv() do
  ["--write"] ->
    File.write!(target, rendered)
    IO.puts("generate_denied_keys: rewrote #{relative}")

  [] ->
    if File.read!(target) == rendered do
      IO.puts("generate_denied_keys: #{relative} matches the census")
    else
      IO.puts(
        :stderr,
        "generate_denied_keys: #{relative} does not match the census; regenerate with --write"
      )

      System.halt(1)
    end
end
