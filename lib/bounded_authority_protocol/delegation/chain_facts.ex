defmodule BoundedAuthorityProtocol.Delegation.ChainFacts do
  @moduledoc """
  Redacted facts about a verified delegation chain.

  `offline_path` is `nil` when the last grant has no offline limits. Otherwise it lists one entry
  for each grant that has them, issuer's grant first: the grant's SHA-256 `digest`, its signed
  `count` and its signed `value`. The host reserves use at every entry before it acts.

  Verification grants no authority to act.
  """
  @enforce_keys [
    :version,
    :root_digest,
    :leaf_digest,
    :issuer,
    :root_key_fingerprint,
    :holder_thumbprint,
    :matched_audience,
    :depth,
    :withdrawal_digest,
    :withdrawal_issued_at,
    :offline_window_end
  ]
  defstruct @enforce_keys ++ [authorization: :not_evaluated, offline_path: nil]

  @typedoc "Verified chain bindings and offline ceilings; never execution authority."
  @type t :: %__MODULE__{
          version: 2,
          root_digest: binary(),
          leaf_digest: binary(),
          issuer: binary(),
          root_key_fingerprint: binary(),
          holder_thumbprint: binary(),
          matched_audience: binary(),
          depth: 1..16,
          withdrawal_digest: binary(),
          withdrawal_issued_at: integer(),
          offline_window_end: integer() | nil,
          authorization: :not_evaluated,
          offline_path: [%{digest: binary(), count: pos_integer(), value: pos_integer()}] | nil
        }
end

defimpl Inspect, for: BoundedAuthorityProtocol.Delegation.ChainFacts do
  def inspect(_value, _options),
    do: Inspect.Algebra.string("#BoundedAuthorityProtocol.Delegation.ChainFacts<redacted>")
end
