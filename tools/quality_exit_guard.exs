defmodule BoundedAuthorityProtocol.QualityExitGuard do
  @moduledoc false

  # A later halt(0) can erase an earlier Mix test failure when both run in one VM.
  def quality_scripts(command, _aliases, _seen) when is_function(command, 1), do: []

  def quality_scripts(command, aliases, seen) do
    [task | _] = String.split(command)

    cond do
      task == "cmd" or MapSet.member?(seen, task) ->
        []

      Map.has_key?(aliases, task) ->
        Enum.flat_map(aliases[task], &quality_scripts(&1, aliases, MapSet.put(seen, task)))

      task == "run" ->
        Regex.scan(~r/(?:^|\s)([^\s]+\.exs)(?:$|\s)/, command)
        |> Enum.flat_map(fn [_match, path] -> loaded_scripts(path, MapSet.new()) end)

      true ->
        []
    end
  end

  def assert_no_success_exit!(ast, path) do
    visitor = fn module, operation, arguments, call, aliases ->
      if process_exit?(module, operation, arguments, aliases), do: [call], else: []
    end

    case elem(walk(ast, %{}, visitor), 0) do
      [] ->
        :ok

      calls ->
        raise(
          "#{path}: successful parent-VM exit: " <> Enum.map_join(calls, ", ", &Macro.to_string/1)
        )
    end
  end

  defp loaded_scripts(path, seen) do
    path = Path.expand(path)

    if MapSet.member?(seen, path) do
      []
    else
      seen = MapSet.put(seen, path)
      ast = Code.string_to_quoted!(File.read!(path))

      visitor = fn module, operation, arguments, _call, _aliases ->
        loaded_paths(module, operation, arguments, path)
      end

      {loaded, _aliases} = walk(ast, %{}, visitor)
      [Path.relative_to_cwd(path) | Enum.flat_map(loaded, &loaded_scripts(&1, seen))]
    end
  end

  defp loaded_paths(Code, operation, arguments, path)
       when operation in [:require_file, :eval_file] do
    resolved =
      case arguments do
        [file] ->
          literal_path(file, path)

        [file, nil] ->
          literal_path(file, path)

        [file, base] ->
          with file when is_binary(file) <- literal_path(file, path),
               base when is_binary(base) <- literal_path(base, path),
               do: Path.expand(file, base)

        _ ->
          nil
      end

    if is_binary(resolved), do: [resolved], else: []
  end

  defp loaded_paths(_module, _operation, _arguments, _path), do: []

  defp literal_path(value, _path) when is_binary(value), do: value
  defp literal_path({:__DIR__, _, _}, path), do: Path.dirname(path)

  defp literal_path({{:., _, [{:__aliases__, _, [:Path]}, :expand]}, _, [value]}, path) do
    case literal_path(value, path) do
      value when is_binary(value) -> Path.expand(value)
      _ -> nil
    end
  end

  defp literal_path({{:., _, [{:__aliases__, _, [:Path]}, operation]}, _, [left, right]}, path)
       when operation in [:join, :expand] do
    with left when is_binary(left) <- literal_path(left, path),
         right when is_binary(right) <- literal_path(right, path) do
      if operation == :join, do: Path.join(left, right), else: Path.expand(left, right)
    end
  end

  defp literal_path(_value, _path), do: nil

  defp walk({:quote, _, _}, aliases, _visitor), do: {[], aliases}

  defp walk({:alias, _, [{{:., _, [base, :{}]}, _, members}]}, aliases, _visitor) do
    base = resolve_owner(base, aliases)

    next =
      Enum.reduce(members, aliases, fn {:__aliases__, _, parts}, scope ->
        Map.put(scope, List.last(parts), Module.concat([base | parts]))
      end)

    {[], next}
  end

  defp walk({:alias, _, [owner | options]}, aliases, _visitor) do
    module = resolve_owner(owner, aliases)

    name =
      case Keyword.get(List.first(options) || [], :as) do
        {:__aliases__, _, parts} -> List.last(parts)
        nil -> module |> Module.split() |> List.last() |> String.to_atom()
      end

    {[], Map.put(aliases, name, module)}
  end

  defp walk({:__block__, _, forms}, aliases, visitor) do
    Enum.reduce(forms, {[], aliases}, fn form, {found, scope} ->
      {values, next} = walk(form, scope, visitor)
      {found ++ values, next}
    end)
  end

  defp walk({{:., _, [owner, operation]}, _, arguments} = call, aliases, visitor)
       when is_list(arguments) do
    found = visitor.(resolve_owner(owner, aliases), operation, arguments, call, aliases)
    {found ++ children([owner | arguments], aliases, visitor), aliases}
  end

  defp walk({operation, _, arguments} = call, aliases, visitor)
       when is_atom(operation) and is_list(arguments) do
    found = visitor.(Kernel, operation, arguments, call, aliases)
    {found ++ children(arguments, aliases, visitor), aliases}
  end

  defp walk(value, aliases, visitor) when is_tuple(value),
    do: {children(Tuple.to_list(value), aliases, visitor), aliases}

  defp walk(value, aliases, visitor) when is_list(value),
    do: {children(value, aliases, visitor), aliases}

  defp walk(_value, aliases, _visitor), do: {[], aliases}

  defp children(forms, aliases, visitor),
    do: Enum.flat_map(forms, fn form -> elem(walk(form, aliases, visitor), 0) end)

  defp process_exit?(module, operation, arguments, _aliases)
       when module in [System, :erlang, :init] and operation in [:halt, :stop],
       do: not match?([code] when is_integer(code) and code > 0, arguments)

  # A literal reason other than a normal or shutdown exit always fails the VM.
  defp process_exit?(module, :exit, [reason], _aliases)
       when module in [Kernel, :erlang] and is_atom(reason),
       do: reason in [:normal, :shutdown]

  defp process_exit?(module, :exit, arguments, _aliases) when module in [Kernel, :erlang],
    do: not match?([{:shutdown, code}] when is_integer(code) and code > 0, arguments)

  defp process_exit?(module, :apply, [owner, operation, arguments], aliases)
       when module in [Kernel, :erlang] do
    target = resolve_owner(owner, aliases)

    (target in [System, :erlang, :init] and operation in [:halt, :stop]) or
      process_exit?(target, operation, arguments, aliases)
  end

  defp process_exit?(_module, _operation, _arguments, _aliases), do: false

  defp resolve_owner({:__aliases__, _, [first | rest]}, aliases),
    do: Module.concat([Map.get(aliases, first, first) | rest])

  defp resolve_owner(owner, _aliases), do: owner
end
