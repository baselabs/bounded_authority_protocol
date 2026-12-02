config = Mix.Project.config()
app = config |> Keyword.fetch!(:app) |> Atom.to_string()

{tracked, 0} = System.cmd("git", ["ls-files", "-z"])
tracked = String.split(tracked, <<0>>, trim: true)

files =
  for entry <- config |> Keyword.fetch!(:package) |> Keyword.fetch!(:files),
      reduce: MapSet.new() do
    files ->
      matches =
        Enum.filter(tracked, fn path ->
          (path == entry or String.starts_with?(path, entry <> "/")) and
            match?({:ok, %File.Stat{type: :regular}}, File.lstat(path))
        end)

      if matches == [], do: Mix.raise("package.files has no tracked regular files for #{entry}")
      MapSet.union(files, MapSet.new(matches))
  end

# The project declares an empty published dependency closure in every supported lane.
runtime_deps =
  Enum.reject(config[:deps], fn
    {_app, _requirement, opts} ->
      opts[:only] != nil and :prod not in List.wrap(opts[:only])

    _ ->
      false
  end)

expected = %{
  app => %{
    "app" => app,
    "directory" => ".",
    "files" => Enum.sort(files),
    "requirements" => %{}
  }
}

manifest = ".github/hex-packages.json" |> File.read!() |> :json.decode()

if runtime_deps != [] or manifest != expected do
  declared = get_in(manifest, [app, "files"]) || []
  missing = Enum.sort(MapSet.difference(files, MapSet.new(declared)))
  extra = Enum.sort(MapSet.difference(MapSet.new(declared), files))

  Mix.raise("""
  Hex package declaration differs from mix.exs and the tracked package files
  Missing from .github/hex-packages.json: #{inspect(missing)}
  Extra in .github/hex-packages.json: #{inspect(extra)}
  Published Mix dependencies: #{inspect(runtime_deps, limit: 10)}
  Check the package key, app, directory, requirements and sorted unique files.
  """)
end

IO.puts("Hex package declaration matches mix.exs")
