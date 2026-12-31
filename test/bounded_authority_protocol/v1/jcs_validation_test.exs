defmodule BoundedAuthorityProtocol.V1.JcsValidationTest do
  use ExUnit.Case

  alias BoundedAuthorityProtocol.V1.Jcs
  alias BoundedAuthorityProtocol.V2.RequestDigest

  @invalid {:error, :invalid}

  test "raw value validation covers every tagged kind without changing canonical bytes" do
    values = [
      :null,
      {:boolean, true},
      {:boolean, false},
      {:integer, -9_007_199_254_740_991},
      {:integer, 9_007_199_254_740_991},
      {:float, -0.0},
      {:float, 1.5},
      {:string, "a\n\"\\é"},
      {:array, []},
      {:array, [:null, {:integer, 1}]},
      {:object, []},
      {:object, [{"z", {:array, [:null]}}, {"😀", {:boolean, true}}]}
    ]

    for value <- values do
      assert :ok == validate(value, %{})
      assert {:ok, _bytes} = Jcs.encode(value, %{})
    end
  end

  test "raw validation refuses malformed types duplicate names and every structural bound" do
    for value <- [
          nil,
          %{},
          {:boolean, 1},
          {:integer, 1.0},
          {:float, 1},
          {:string, <<255>>},
          {:object, [{:bad, :null}]},
          {:object, [{"a", :null}, {"a", :null}]},
          {:array, [:null | :bad]},
          {:object, [{"a", :null} | :bad]}
        ] do
      assert @invalid == validate(value, %{})
    end

    for {value, bounds} <- [
          {{:integer, 11}, %{integer_magnitude: 10}},
          {{:integer, -11}, %{integer_magnitude: 10}},
          {{:float, 2.0}, %{float_magnitude: 1}},
          {{:float, -2.0}, %{float_magnitude: 1}},
          {{:string, "é"}, %{string_bytes: 1}},
          {{:object, [{"é", :null}]}, %{key_bytes: 1}},
          {{:array, [:null, :null]}, %{array_items: 1}},
          {{:object, [{"a", :null}, {"b", :null}]}, %{object_members: 1}},
          {{:array, [{:array, [:null]}]}, %{depth: 1}},
          {{:array, [:null, :null]}, %{total_nodes: 2}},
          {:null, %{unknown: 1}},
          {:null, %{jcs_bytes: 0}}
        ] do
      assert @invalid == validate(value, bounds)
    end
  end

  test "bounds validation emits no JSON and performs no UTF16 key sorting" do
    value = {:object, [{"z", {:float, 3.0}}, {"a", {:string, "escaped\nvalue"}}]}

    watched = [
      {{Jcs, :encode, 2}, []},
      {{Jcs, :utf16_key, 1}, [:local]},
      {{Jcs, :escape_string, 1}, [:local]},
      {{Jcs, :ecmascript_number, 1}, [:local]}
    ]

    assert {{:ok, _}, known} = observed(fn -> Jcs.encode(value, %{}) end, watched)
    assert count(known, Jcs, :encode) == 1
    assert count(known, Jcs, :utf16_key) == 2
    assert count(known, Jcs, :escape_string) > 0
    assert count(known, Jcs, :ecmascript_number) > 0

    assert :ok == validate(value, %{jcs_bytes: 1})
    {result, events} = observed(fn -> validate(value, %{}) end, watched)
    assert result == :ok
    assert events == []
    assert @invalid == RequestDigest.digest("read", value, %{jcs_bytes: 1})
  end

  test "request digest emits only its one canonical typed request" do
    value = {:object, [{"z", {:float, 3.0}}, {"a", :null}]}
    watched = [{{Jcs, :encode, 2}, []}]
    assert {{:ok, _}, known} = observed(fn -> Jcs.encode(value, %{}) end, watched)
    assert count(known, Jcs, :encode) == 1

    assert {{:ok, _}, events} =
             observed(fn -> RequestDigest.digest("read", value, %{}) end, watched)

    assert count(events, Jcs, :encode) == 1
  end

  test "over-limit projection refuses before JCS encoding" do
    watched = [{{Jcs, :encode, 2}, []}]

    assert {{:ok, _}, known} =
             observed(fn -> RequestDigest.digest("read", :null, %{}) end, watched)

    assert count(known, Jcs, :encode) == 1

    invalid = {:array, List.duplicate(:null, 257)}

    assert {@invalid, events} =
             observed(fn -> RequestDigest.digest("read", invalid, %{}) end, watched)

    assert count(events, Jcs, :encode) == 0
  end

  test "improper arrays and objects return the fixed error in both entry points" do
    for value <- [{:array, [:null | :bad]}, {:object, [{"a", :null} | :bad]}] do
      assert @invalid == Jcs.encode(value, %{})
      assert @invalid == validate(value, %{})
    end
  end

  defp validate(value, limits) do
    Code.ensure_loaded!(Jcs)

    assert function_exported?(Jcs, :validate_value, 2),
           "raw JCS value validation is not implemented"

    Jcs.validate_value(value, limits)
  end

  defp count(events, module, function),
    do: Enum.count(events, fn {m, f, _args} -> m == module and f == function end)

  defp observed(fun, watched) do
    owner = self()

    for {{module, _, _}, _flags} <- watched, do: Code.ensure_loaded!(module)

    {pid, monitor} =
      spawn_monitor(fn ->
        receive do
          :go -> send(owner, {:result, fun.()})
        end
      end)

    :erlang.trace(pid, true, [:call])
    for {mfa, flags} <- watched, do: assert(:erlang.trace_pattern(mfa, true, flags) == 1)
    send(pid, :go)

    result =
      receive do
        {:result, value} ->
          value

        {:DOWN, ^monitor, :process, ^pid, reason} ->
          flunk("observer worker failed: #{inspect(reason)}")
      after
        10_000 -> flunk("observer result timed out")
      end

    receive do
      {:DOWN, ^monitor, :process, ^pid, :normal} -> :ok
    after
      10_000 -> flunk("observer worker did not exit")
    end

    delivery = :erlang.trace_delivered(pid)

    receive do
      {:trace_delivered, ^pid, ^delivery} -> :ok
    after
      10_000 -> flunk("observer delivery timed out")
    end

    for {mfa, flags} <- watched, do: :erlang.trace_pattern(mfa, false, flags)
    {result, drain(pid, [])}
  end

  defp drain(pid, events) do
    receive do
      {:trace, ^pid, :call, {module, function, arguments}} ->
        drain(pid, [{module, function, arguments} | events])
    after
      0 -> Enum.reverse(events)
    end
  end
end
