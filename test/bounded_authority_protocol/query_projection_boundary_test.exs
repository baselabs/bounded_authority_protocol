defmodule BoundedAuthorityProtocol.QueryProjectionBoundaryTest do
  use ExUnit.Case, async: true

  alias BoundedAuthorityProtocol.QueryProjection, as: QP
  alias BoundedAuthorityProtocol.QueryProjection.NormalizedQuery
  alias BoundedAuthorityProtocol.V2.RequestDigest

  test "public boundaries refuse wrong native kinds and malformed object members" do
    invalid = {:error, :invalid}

    query = %NormalizedQuery{
      resource: "r",
      field: "f",
      arguments: {:object, []},
      filter: {:array, [{:string, "true"}]},
      selections: {:array, []},
      sort: {:array, []},
      page: {:object, []}
    }

    assert {:ok, _} = QP.project(query, %{})
    for input <- [nil, :null, 3, [], %{}], do: assert(invalid == QP.decode(input, %{}))

    for value <- [:null, {:array, []}, {:boolean, true}],
        do: assert(invalid == QP.artifact(value, %{}))

    for members <- [[:bad_member], [{"missing-value"}], [{3, :null}]] do
      assert invalid == QP.project(%{query | arguments: {:object, members}}, %{})
    end

    assert invalid ==
             QP.project(%{query | selections: {:array, [{:array, [{:integer, 1}]}]}}, %{})

    assert invalid == QP.project(%{query | sort: :null}, %{})
    assert invalid == QP.project(%{query | page: :null}, %{})
    assert invalid == RequestDigest.canonical_bytes(:not_binary, :null, %{})
    assert invalid == RequestDigest.digest_raw_from_canonical(:null)
  end
end
