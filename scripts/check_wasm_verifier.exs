# Offline artifact metadata checker; no Rust/Python/engine process is launched.
defmodule BoundedAuthorityProtocol.WasmVerifierCheck do
  @moduledoc false
  @release ~w(source_commit artifact_sha256 source_tree_sha256 guest_lock_sha256 host_lock_sha256 wrapper_schema_sha256 compiler build engine inventory corpora fuel dependency_features)
  @fixed ~w(bounded_authority_verifier.wasm build-record.json sbom.cdx.json THIRD-PARTY-NOTICES)
  @function_exports %{
    "bap_archive_ptr" => 0,
    "bap_verify_offline_anchored_export" => 2,
    "bap_request_ptr" => 0,
    "bap_response_ptr" => 0,
    "bap_response_len" => 0,
    "bap_verify_grant" => 2,
    "bap_check_http_envelope" => 2,
    "bap_check_loopback_envelope" => 1,
    "bap_check_artifact_envelope" => 1
  }
  @optional_globals ~w(__data_end __heap_base)
  @features ~w(bulk-memory multivalue mutable-globals nontrapping-fptoint reference-types sign-ext)
  @engine_features ~w(runtime cranelift std reexport-wasmparser)
  @resolved ~w(cranelift once_cell reexport-wasmparser runtime std wasmtime-jit-icache-coherence)
  @normal_scope "normal Cargo guest closure"
  @rust_scope "compiler-provided-library-notice-set; exact linked archive members not measured"
  @bundle_scope "normal Cargo guest closure plus compiler-provided Rust library notices; reference-host and build-only crates excluded"
  @source_roots ~w(sdks/rust/Cargo.toml sdks/rust/Cargo.lock sdks/rust/src sdks/rust/wasm/rust-toolchain.toml sdks/rust/wasm/guest)
  # Exact current build.wrapper_manifest inputs; refresh with any owner change.
  @wrapper_roots ~w(sdks/rust/wasm/host/src sdks/rust/wasm/host/Cargo.toml sdks/rust/wasm/host/build.rs sdks/rust/wasm/guest/abi.json sdks/rust/wasm/build.py sdks/rust/wasm/bundle.py sdks/rust/wasm/execution_receipts.py sdks/rust/wasm/dependency_features.py)
  @mapped %{
    "sdks/rust/conformance/priv/conformance/application-profiles/offline-chain/index.json" =>
      "priv/conformance/application-profiles/offline-chain/index.json",
    "sdks/rust/conformance/priv/conformance/application-profiles/local-loopback-http/v1/index.json" =>
      "priv/conformance/application-profiles/local-loopback-http/v1/index.json",
    "sdks/rust/conformance/priv/conformance/application-profiles/detached-artifact/index.json" =>
      "priv/conformance/application-profiles/detached-artifact/index.json",
    "sdks/rust/conformance/priv/conformance/v1/corpus/index.json" =>
      "priv/conformance/v1/corpus/index.json",
    "sdks/rust/conformance/priv/conformance/v2/corpus/index.json" =>
      "priv/conformance/v2/corpus/index.json",
    "sdks/rust/conformance/priv/conformance/v3/corpus/index.json" =>
      "priv/conformance/v3/corpus/index.json",
    "sdks/rust/conformance/priv/conformance/strict-ed25519/index.json" =>
      "priv/conformance/strict-ed25519/index.json"
  }
  @archive_fixture "sdks/rust/wasm/host/tests/data/maximum-archive.json"
  @maximum_fixture "sdks/rust/wasm/host/tests/data/maximum-workloads.json"
  @shipped ~w(priv/conformance/application-profiles/detached-artifact/index.json priv/conformance/application-profiles/local-loopback-http/v1/index.json priv/conformance/application-profiles/offline-chain/index.json)

  def main(arguments) do
    {mode, root} =
      case arguments do
        [] ->
          {:repository, repository_root!()}

        ["--repository-root", root] when root != "" ->
          {:repository, Path.expand(root)}

        ["--package-root", root] when root != "" ->
          {:package, Path.expand(root)}

        _ ->
          IO.puts(
            :stderr,
            "wasm verifier check: unknown arguments; usage: check_wasm_verifier.exs [--repository-root PATH | --package-root PATH]"
          )

          System.halt(2)
      end

    try do
      result = check!(root, mode)

      label =
        if mode == :repository,
          do: "repository source and artifact identity",
          else: "package artifact identity; source inputs retained as provenance"

      IO.puts(
        "WASM verifier #{label}: module=#{result.module} record=#{result.record} sbom=#{result.sbom} notices=#{result.notices} files=#{result.files} components=#{result.components}"
      )
    rescue
      error ->
        IO.puts(:stderr, "wasm verifier check failed: " <> Exception.message(error))
        System.halt(1)
    end
  end

  defp repository_root!, do: Path.expand("..", __DIR__)

  def check!(root, mode) when mode in [:repository, :package] do
    directory!(root)
    folder = Path.join(root, "priv/wasm-verifier")
    directory!(Path.join(root, "priv"))
    directory!(folder)
    {record, record_raw} = document!(Path.join(folder, "build-record.json"))
    record!(record)
    module = safe_file!(folder, "bounded_authority_verifier.wasm")
    bytes = File.read!(module)
    parsed = module_inventory!(bytes)

    ensure!(
      parsed == Map.take(record["inventory"], ~w(imports exports memory tables)),
      "module inventory differs from record"
    )

    ensure!(sha(bytes) == record["artifact_sha256"], "module artifact_sha256 mismatch")
    {sbom, sbom_raw} = document!(Path.join(folder, "sbom.cdx.json"))
    entries = sbom!(root, folder, mode, record, record_raw, sbom)
    expected = Enum.sort(@fixed ++ Enum.map(entries, & &1["path"]))
    roster!(folder, expected)
    corpora!(root, mode, record["corpora"])
    if mode == :repository, do: sources!(root, record)

    %{
      module: record["artifact_sha256"],
      record: sha(record_raw),
      sbom: sha(sbom_raw),
      notices: hash_file!(safe_file!(folder, "THIRD-PARTY-NOTICES")),
      files: length(expected),
      components: length(sbom["components"])
    }
  end

  # Inspect bounded core inventory sections, not instruction semantics. The pinned
  # real-engine build remains responsible for complete Wasm validation/features.
  @doc false
  def module_inventory!(<<0, 97, 115, 109, 1, 0, 0, 0, body::binary>>) do
    sections = module_sections!(body, %{})
    ensure!(Enum.all?([1, 3, 5, 7, 10], &Map.has_key?(sections, &1)), "module required sections")
    types = sections[1] |> module_vector!(&module_function_type!/1) |> List.to_tuple()
    functions = sections[3] |> module_vector!(&module_u32!/1) |> List.to_tuple()
    {code_count, _bodies} = module_u32!(sections[10])
    ensure!(code_count == tuple_size(functions), "module function/code count")

    globals =
      sections |> Map.get(6, <<0>>) |> module_vector!(&module_global!/1) |> List.to_tuple()

    tables = sections |> Map.get(4, <<0>>) |> module_vector!(&module_table!/1)
    ensure!(length(tables) <= 1, "module table count")
    {memory_count, memory} = module_u32!(sections[5])
    ensure!(memory_count == 1, "module memory count")
    {memory, tail} = module_memory!(memory)
    ensure!(tail == <<>>, "module memory trailing bytes")
    exports = module_vector!(sections[7], &module_export!(&1, types, functions, globals))
    names = unique_map!(exports, "name", "module export")

    ensure!(
      Enum.all?(["memory" | Map.keys(@function_exports)], &Map.has_key?(names, &1)),
      "module export policy"
    )

    %{
      "imports" => [],
      "exports" => Enum.sort_by(exports, & &1["name"]),
      "memory" => memory,
      "tables" => tables
    }
  end

  def module_inventory!(_bytes), do: raise("core-WASM header")

  defp module_sections!(<<>>, sections), do: sections

  defp module_sections!(<<id, bytes::binary>>, sections) do
    ensure!(id in 0..12, "module section id")
    ensure!(id != 2, "module import section")
    ensure!(id != 8, "module start section")
    {size, bytes} = module_u32!(bytes)
    {body, tail} = module_take!(bytes, size, "module section size")

    if id == 0 do
      module_sections!(tail, sections)
    else
      ensure!(not Map.has_key?(sections, id), "module duplicate section")
      module_sections!(tail, Map.put(sections, id, body))
    end
  end

  defp module_u32!(bytes), do: module_u32!(bytes, 0, 0)

  defp module_u32!(<<byte, tail::binary>>, shift, value) when shift < 35 do
    ensure!(shift < 28 or byte < 16, "module u32 overflow")
    value = Bitwise.bor(value, Bitwise.bsl(Bitwise.band(byte, 127), shift))
    if byte < 128, do: {value, tail}, else: module_u32!(tail, shift + 7, value)
  end

  defp module_u32!(_bytes, _shift, _value), do: raise("module truncated u32")

  defp module_take!(bytes, size, label) do
    ensure!(size <= byte_size(bytes), label)
    <<head::binary-size(^size), tail::binary>> = bytes
    {head, tail}
  end

  defp module_vector!(bytes, reader) do
    {count, bytes} = module_u32!(bytes)
    {values, tail} = module_items!(count, bytes, reader, [])
    ensure!(tail == <<>>, "module vector trailing bytes")
    values
  end

  defp module_items!(0, bytes, _reader, acc), do: {Enum.reverse(acc), bytes}

  defp module_items!(count, bytes, reader, acc) do
    ensure!(count <= byte_size(bytes), "module vector count")
    {value, tail} = reader.(bytes)
    module_items!(count - 1, tail, reader, [value | acc])
  end

  defp module_values!(bytes) do
    {count, bytes} = module_u32!(bytes)
    module_items!(count, bytes, &module_value_type!/1, [])
  end

  defp module_value_type!(<<byte, tail::binary>>) do
    name =
      %{
        127 => "i32",
        126 => "i64",
        125 => "f32",
        124 => "f64",
        112 => "funcref",
        111 => "externref"
      }[byte]

    ensure!(is_binary(name), "module value type")
    {name, tail}
  end

  defp module_value_type!(_bytes), do: raise("module value type")

  defp module_function_type!(<<96, bytes::binary>>) do
    {parameters, bytes} = module_values!(bytes)
    {results, tail} = module_values!(bytes)
    {{parameters, results}, tail}
  end

  defp module_function_type!(_bytes), do: raise("module function type")

  defp module_memory!(bytes) do
    {flags, bytes} = module_u32!(bytes)
    ensure!(flags == 1, "module memory flags")
    {initial, bytes} = module_u32!(bytes)
    {maximum, tail} = module_u32!(bytes)
    ensure!(initial <= maximum, "module memory limits")
    ensure!(maximum <= 1024, "module memory ceiling")

    {%{
       "initial_pages" => initial,
       "maximum_pages" => maximum,
       "shared" => false,
       "memory64" => false
     }, tail}
  end

  defp module_table!(<<112, bytes::binary>>) do
    {flags, bytes} = module_u32!(bytes)
    ensure!(flags == 1, "module table flags")
    {initial, bytes} = module_u32!(bytes)
    {maximum, tail} = module_u32!(bytes)
    ensure!(initial <= 32768 and maximum == initial, "module table limits")
    {%{"initial" => initial, "maximum" => maximum, "element" => "funcref"}, tail}
  end

  defp module_table!(_bytes), do: raise("module table type")

  defp module_global!(bytes) do
    {type, bytes} = module_value_type!(bytes)
    {<<mutable>>, bytes} = module_take!(bytes, 1, "module global type")
    ensure!(mutable in [0, 1], "module global mutability")
    tail = module_initializer!(bytes)
    {%{"kind" => "global", "type" => type, "mutable" => mutable == 1}, tail}
  end

  defp module_initializer!(<<opcode, bytes::binary>>) do
    tail =
      case opcode do
        65 -> module_skip_leb!(bytes, 5)
        66 -> module_skip_leb!(bytes, 10)
        67 -> elem(module_take!(bytes, 4, "module global initializer"), 1)
        68 -> elem(module_take!(bytes, 8, "module global initializer"), 1)
        35 -> elem(module_u32!(bytes), 1)
        208 -> module_skip_leb!(bytes, 5)
        210 -> elem(module_u32!(bytes), 1)
        _ -> raise "module global initializer"
      end

    {ending, tail} = module_take!(tail, 1, "module global initializer")
    ensure!(ending == <<11>>, "module global initializer")
    tail
  end

  defp module_initializer!(_bytes), do: raise("module global initializer")

  defp module_skip_leb!(<<byte, tail::binary>>, remaining) when remaining > 0 do
    if byte < 128, do: tail, else: module_skip_leb!(tail, remaining - 1)
  end

  defp module_skip_leb!(_bytes, _remaining), do: raise("module global initializer")

  defp module_export!(bytes, types, functions, globals) do
    {size, bytes} = module_u32!(bytes)
    {name, bytes} = module_take!(bytes, size, "module export name")
    ensure!(String.valid?(name), "module export name")
    {<<kind>>, bytes} = module_take!(bytes, 1, "module export kind")
    {index, tail} = module_u32!(bytes)
    type = module_export_type!(name, kind, index, types, functions, globals)
    {%{"name" => name, "type" => type}, tail}
  end

  defp module_export_type!("memory", 2, 0, _types, _functions, _globals),
    do: %{"kind" => "memory"}

  defp module_export_type!(name, 0, index, types, functions, _globals) do
    ensure!(Map.has_key?(@function_exports, name), "module export policy")
    {parameters, results} = module_index!(types, module_index!(functions, index))

    ensure!(
      parameters == List.duplicate("i32", @function_exports[name]) and results == ["i32"],
      "module export policy"
    )

    %{"kind" => "function", "parameters" => length(parameters), "results" => results}
  end

  defp module_export_type!(name, 3, index, _types, _functions, globals) do
    ensure!(name in @optional_globals, "module export policy")
    type = module_index!(globals, index)

    ensure!(
      type == %{"kind" => "global", "type" => "i32", "mutable" => false},
      "module export policy"
    )

    type
  end

  defp module_export_type!(_name, _kind, _index, _types, _functions, _globals),
    do: raise("module export policy")

  defp module_index!(values, index) do
    ensure!(index < tuple_size(values), "module export index")
    elem(values, index)
  end

  # Same value domain and byte spelling as build.canonical; not the public wire
  # decoder/JCS facade. OTP parses artifact metadata above the wire65KiB ceiling.
  def canonical(value), do: value |> canonical_value() |> IO.iodata_to_binary()
  defp canonical_value(value) when value in [nil, :null], do: "null"
  defp canonical_value(true), do: "true"
  defp canonical_value(false), do: "false"

  defp canonical_value(value)
       when is_integer(value) and value >= -9_007_199_254_740_991 and
              value <= 9_007_199_254_740_991,
       do: Integer.to_string(value)

  defp canonical_value(value) when is_binary(value) do
    ensure!(String.valid?(value), "metadata UTF8 string")
    [34, for(<<point::utf8 <- value>>, do: escape(point)), 34]
  end

  defp canonical_value(value) when is_list(value),
    do: [91, Enum.intersperse(Enum.map(value, &canonical_value/1), ","), 93]

  defp canonical_value(value) when is_map(value) do
    ensure!(
      Enum.all?(Map.keys(value), &(is_binary(&1) and ascii?(&1))),
      "metadata ASCII object keys"
    )

    pairs =
      value
      |> Enum.sort_by(&elem(&1, 0))
      |> Enum.map(fn {key, member} -> [canonical_value(key), ":", canonical_value(member)] end)

    [123, Enum.intersperse(pairs, ","), 125]
  end

  defp canonical_value(_value), do: raise("metadata value outside canonical artifact domain")
  defp escape(34), do: "\\\""
  defp escape(92), do: "\\\\"
  defp escape(8), do: "\\b"
  defp escape(9), do: "\\t"
  defp escape(10), do: "\\n"
  defp escape(12), do: "\\f"
  defp escape(13), do: "\\r"

  defp escape(point) when point < 32,
    do: "\\u" <> String.pad_leading(String.downcase(Integer.to_string(point, 16)), 4, "0")

  defp escape(point), do: <<point::utf8>>

  defp document!(path) do
    regular!(path)
    raw = File.read!(path)
    value = metadata_decode!(raw)
    ensure!(canonical(value) == raw, "canonical metadata bytes: #{Path.basename(path)}")
    {value, raw}
  end

  defp embedded!(raw) when is_binary(raw) do
    value = metadata_decode!(raw)
    ensure!(canonical(value) == raw, "canonical embedded metadata")
    value
  end

  # OTP ordinary metadata decoding keeps object pairs until duplicate/escaped-duplicate
  # names have been checked. This is separate from the public bounded wire parser.
  defp metadata_decode!(raw) do
    decoders = %{
      object_finish: fn pairs, accumulator ->
        object =
          Enum.reduce(pairs, %{}, fn {key, value}, members ->
            ensure!(not Map.has_key?(members, key), "duplicate metadata object key")
            Map.put(members, key, value)
          end)

        {object, accumulator}
      end
    }

    {value, :ok, remaining} = :json.decode(raw, :ok, decoders)
    ensure!(remaining == "", "trailing metadata bytes")
    value
  end

  defp record!(r) do
    shape!(r, @release, "release record keys")

    Enum.each(
      ~w(artifact_sha256 source_tree_sha256 guest_lock_sha256 host_lock_sha256 wrapper_schema_sha256),
      &digest!(r[&1])
    )

    ensure!(
      is_binary(r["source_commit"]) and Regex.match?(~r/\A[0-9a-f]{40}\z/, r["source_commit"]),
      "source_commit format"
    )

    compiler_build!(r)
    inventory!(r["inventory"])
    features!(r)
    fuel!(r["fuel"])
    ensure!(is_map(r["corpora"]) and map_size(r["corpora"]) > 0, "record corpora")

    Enum.each(r["corpora"], fn {path, digest} ->
      relative!(path)
      digest!(digest)
    end)
  end

  defp compiler_build!(r) do
    c = r["compiler"]

    shape!(
      c,
      ~w(release commit_hash host target target_features target_libraries_sha256),
      "compiler"
    )

    ensure!(
      c["release"] == "1.99.1" and c["target"] == "wasm32-unknown-unknown" and
        is_binary(c["host"]) and String.ends_with?(c["host"], "-unknown-linux-gnu"),
      "compiler pin/target"
    )

    ensure!(
      is_binary(c["commit_hash"]) and Regex.match?(~r/\A[0-9a-f]{40}\z/, c["commit_hash"]) and
        c["target_features"] == @features,
      "compiler commit/features"
    )

    digest!(c["target_libraries_sha256"])
    b = r["build"]
    shape!(b, ~w(profile flags path_remapping tools linux_image guest_normal_packages), "build")

    ensure!(
      b["profile"] == %{
        "opt_level" => 3,
        "lto" => true,
        "codegen_units" => 1,
        "panic" => "abort",
        "debug" => false,
        "strip" => "symbols",
        "incremental" => false
      },
      "release profile"
    )

    ensure!(
      b["flags"] == ["-C link-arg=--max-memory=67108864"] and
        b["path_remapping"] == %{
          "checkout" => "/bap",
          "cargo_home" => "/cargo",
          "sysroot" => "/rustc"
        },
      "release flags/remapping"
    )

    shape!(b["tools"], ~w(cargo python3 rust-lld rustc), "build tools")
    Enum.each(b["tools"], fn {_name, hash} -> digest!(hash) end)
    image = b["linux_image"]
    shape!(image, ~w(architecture digest_kind image_id os_release_sha256), "Linux image")

    ensure!(
      image["digest_kind"] == "docker-image-id" and is_binary(image["architecture"]) and
        image["architecture"] != "",
      "Linux image identity kind"
    )

    ensure!(
      is_binary(image["image_id"]) and
        Regex.match?(~r/\Asha256:[0-9a-f]{64}\z/, image["image_id"]),
      "Linux image ID"
    )

    digest!(image["os_release_sha256"])
    e = r["engine"]
    shape!(e, ~w(name version default_features features resolved_features), "engine")

    ensure!(
      e == %{
        "name" => "Wasmtime",
        "version" => "50.0.3",
        "default_features" => false,
        "features" => @engine_features,
        "resolved_features" => @resolved
      },
      "engine pin/features"
    )
  end

  defp inventory!(v) do
    shape!(v, ~w(imports exports memory tables features), "inventory")
    ensure!(v["imports"] == [] and v["features"] == @features, "recorded import/feature policy")
    m = v["memory"]
    shape!(m, ~w(initial_pages maximum_pages shared memory64), "memory")

    ensure!(
      is_integer(m["initial_pages"]) and m["initial_pages"] in 0..1024 and
        m["maximum_pages"] == 1024 and m["shared"] === false and m["memory64"] === false,
      "recorded memory policy"
    )

    ensure!(is_list(v["tables"]) and length(v["tables"]) <= 1, "recorded table count")

    Enum.each(v["tables"], fn t ->
      shape!(t, ~w(initial maximum element), "table")

      ensure!(
        is_integer(t["initial"]) and t["initial"] in 0..32768 and t["maximum"] == t["initial"] and
          t["element"] == "funcref",
        "recorded table policy"
      )
    end)

    required = @function_exports

    exports = unique_map!(v["exports"], "name", "export")

    ensure!(
      Map.has_key?(exports, "memory") and
        Enum.all?(Map.keys(required), &Map.has_key?(exports, &1)),
      "recorded required exports"
    )

    ensure!(
      Enum.map(v["exports"], & &1["name"]) == Enum.sort(Map.keys(exports)),
      "sorted exports"
    )

    Enum.each(exports, fn {name, entry} ->
      shape!(entry, ~w(name type), "export entry")

      expected =
        cond do
          name == "memory" ->
            %{"kind" => "memory"}

          Map.has_key?(required, name) ->
            %{"kind" => "function", "parameters" => required[name], "results" => ["i32"]}

          name in @optional_globals ->
            %{"kind" => "global", "type" => "i32", "mutable" => false}

          true ->
            raise "recorded unexpected export"
        end

      ensure!(entry["type"] == expected, "recorded export signature")
    end)
  end

  defp features!(r) do
    shape!(r["dependency_features"], ~w(guest host), "feature scopes")

    for {scope, target, profile} <- [
          {"guest", r["compiler"]["target"], "release"},
          {"host", r["compiler"]["host"], "dev"}
        ] do
      f = r["dependency_features"][scope]
      shape!(f, ~w(target target_cfg profile selection packages), "feature inventory")
      ensure!(f["target"] == target and f["profile"] == profile, "feature target/profile")
      sorted_strings!(f["target_cfg"], true, "target cfg")
      packages = f["packages"]
      ensure!(is_list(packages) and packages != [], "nonempty normal package identities")

      Enum.each(packages, fn p ->
        shape!(p, ~w(name version source lock_entry_sha256 features), "normal package")
        package_identity!(p)
        sorted_strings!(p["features"], false, "package features")
      end)

      identities = Enum.map(packages, &{&1["name"], &1["version"], canonical(&1["source"])})

      ensure!(
        identities == Enum.sort(Enum.uniq(identities)),
        "unique sorted full package identities"
      )

      ensure!(
        length(Enum.uniq(Enum.map(packages, & &1["lock_entry_sha256"]))) == length(packages),
        "unique lock identities"
      )

      selection = f["selection"]

      shape!(
        selection,
        ~w(root default_features requested_features resolved_root_features),
        "feature selection"
      )

      ensure!(
        selection["default_features"] === true and selection["requested_features"] == [],
        "release root/default feature selection"
      )

      root = selection["root"]
      shape!(root, ~w(name version source lock_entry_sha256), "root identity")
      package_identity!(root)
      matches = Enum.filter(packages, &(Map.drop(&1, ["features"]) == root))

      ensure!(
        length(matches) == 1 and hd(matches)["features"] == selection["resolved_root_features"],
        "resolved root feature identity"
      )

      expected_path = "sdks/rust/wasm/" <> scope

      ensure!(
        root["source"] == %{"kind" => "path", "path" => expected_path},
        "normal root source"
      )

      if scope == "guest",
        do:
          ensure!(
            r["build"]["guest_normal_packages"] == length(packages),
            "normal guest count tie-out"
          )
    end
  end

  defp package_identity!(p) do
    ensure!(
      is_binary(p["name"]) and p["name"] != "" and is_binary(p["version"]) and p["version"] != "",
      "package name/version"
    )

    digest!(p["lock_entry_sha256"])

    case p["source"] do
      %{"kind" => "path", "path" => path} = source ->
        shape!(source, ~w(kind path), "path source")
        relative!(path)

      %{"kind" => "registry", "source" => source, "checksum" => sum} = identity ->
        shape!(identity, ~w(kind source checksum), "registry source")

        ensure!(
          is_binary(source) and
            (String.starts_with?(source, "registry+") or String.starts_with?(source, "sparse+")),
          "registry identity"
        )

        digest!(sum)

      %{"kind" => "git", "source" => source} = identity ->
        shape!(identity, ~w(kind source), "git source")
        ensure!(is_binary(source) and String.starts_with?(source, "git+"), "git identity")

      _ ->
        raise "unsupported package source"
    end
  end

  defp fuel!(fuel) do
    shape!(
      fuel,
      ~w(budget case_count generated_cases maximum_consumed routes archive_budget archive_maximum_consumed),
      "fuel"
    )

    ensure!(
      positive?(fuel["maximum_consumed"]) and fuel["budget"] == 395_669_028 and
        fuel["maximum_consumed"] <= fuel["budget"] and positive?(fuel["archive_maximum_consumed"]) and
        fuel["archive_budget"] == 4 * fuel["archive_maximum_consumed"] and
        positive?(fuel["case_count"]),
      "frozen existing-route budget and four-times archive maximum fuel"
    )

    sorted =
      Enum.sort(
        ~w(bap_verify_grant:1 bap_verify_grant:2 bap_verify_grant:3 bap_check_http_envelope:1 bap_check_http_envelope:2 bap_check_http_envelope:3 bap_check_loopback_envelope:1 bap_check_artifact_envelope:2 bap_verify_offline_anchored_export:1)
      )

    ensure!(
      is_map(fuel["routes"]) and Enum.sort(Map.keys(fuel["routes"])) == sorted and
        Enum.all?(Map.values(fuel["routes"]), &positive?/1),
      "fuel route inventory"
    )

    ensure!(Enum.sum(Map.values(fuel["routes"])) == fuel["case_count"], "fuel case aggregation")
    strings!(fuel["generated_cases"], true, "generated fuel cases")

    ensure!(
      length(Enum.uniq(fuel["generated_cases"])) == length(fuel["generated_cases"]),
      "generated fuel case uniqueness"
    )
  end

  defp sbom!(root, folder, mode, record, raw, sbom) do
    shape!(
      sbom,
      ["$schema" | ~w(bomFormat specVersion version metadata components dependencies)],
      "SBOM document"
    )

    ensure!(
      sbom["$schema"] == "http://cyclonedx.org/schema/bom-1.6.schema.json" and
        sbom["bomFormat"] == "CycloneDX" and sbom["specVersion"] == "1.6" and
        sbom["version"] === 1,
      "SBOM format"
    )

    shape!(sbom["metadata"], ~w(component properties), "SBOM metadata")
    artifact = "urn:sha256:" <> record["artifact_sha256"]

    ensure!(
      sbom["metadata"]["component"] == %{
        "type" => "file",
        "bom-ref" => artifact,
        "name" => "bounded_authority_verifier.wasm",
        "hashes" => [%{"alg" => "SHA-256", "content" => record["artifact_sha256"]}]
      },
      "SBOM artifact component"
    )

    props = properties!(sbom["metadata"])

    expected = %{
      "bap:module_sha256" => record["artifact_sha256"],
      "bap:release_record_sha256" => sha(raw),
      "bap:source_tree_sha256" => record["source_tree_sha256"],
      "bap:guest_lock_sha256" => record["guest_lock_sha256"],
      "bap:host_lock_sha256" => record["host_lock_sha256"],
      "bap:compiler_sha256" => sha(canonical(record["compiler"])),
      "bap:scope" => @bundle_scope
    }

    ensure!(
      Enum.sort(Map.keys(props)) ==
        Enum.sort(Map.keys(expected) ++ ["bap:bundle_generator_sha256", "bap:notices_sha256"]),
      "SBOM binding property keys"
    )

    ensure!(
      Enum.all?(expected, fn {key, value} -> props[key] == value end),
      "SBOM complete release binding"
    )

    digest!(props["bap:bundle_generator_sha256"])
    digest!(props["bap:notices_sha256"])

    if mode == :repository,
      do:
        ensure!(
          props["bap:bundle_generator_sha256"] ==
            hash_file!(Path.join(root, "sdks/rust/wasm/bundle.py")),
          "bundle generator source digest"
        )

    expected_packages =
      Map.new(
        record["dependency_features"]["guest"]["packages"],
        &{"urn:sha256:" <> &1["lock_entry_sha256"], &1}
      )

    rust_ref = "urn:sha256:" <> record["compiler"]["target_libraries_sha256"]
    components = unique_map!(sbom["components"], "bom-ref", "component")

    ensure!(
      Enum.sort(Map.keys(components)) == Enum.sort(Map.keys(expected_packages) ++ [rust_ref]),
      "SBOM normal closure identities"
    )

    ensure!(
      Enum.map(sbom["components"], & &1["bom-ref"]) == Enum.sort(Map.keys(components)),
      "sorted components"
    )

    all_entries =
      Enum.flat_map(sbom["components"], fn component ->
        if component["bom-ref"] == rust_ref,
          do: rust_component!(component, record),
          else: package_component!(component, expected_packages[component["bom-ref"]], record)

        own = embedded!(properties!(component)["bap:files"])
        entries!(root, folder, mode, component, own)
        own
      end)

    ensure!(
      length(Enum.uniq(Enum.map(all_entries, & &1["path"]))) == length(all_entries),
      "duplicate retained file identity"
    )

    graph!(
      sbom["dependencies"],
      components,
      artifact,
      "urn:sha256:" <>
        record["dependency_features"]["guest"]["selection"]["root"]["lock_entry_sha256"],
      rust_ref
    )

    actual = File.read!(safe_file!(folder, "THIRD-PARTY-NOTICES"))

    ensure!(
      actual == notices(sbom) and sha(actual) == props["bap:notices_sha256"],
      "distribution notices bytes"
    )

    all_entries
  end

  defp package_component!(c, identity, record) do
    ensure!(identity != nil, "component has no guest identity")
    source = identity["source"]
    registry = source["kind"] == "registry"
    ensure!(registry or source["kind"] == "path", "guest bundle source kind")

    keys =
      ~w(type bom-ref name version licenses properties) ++
        if(registry, do: ~w(purl hashes), else: [])

    shape!(c, keys, "guest component")

    ensure!(
      c["type"] == "library" and c["name"] == identity["name"] and
        c["version"] == identity["version"],
      "component name/version"
    )

    p = properties!(c)

    shape!(
      p,
      ~w(bap:scope bap:lock_entry_sha256 bap:source bap:features bap:declared_license bap:selected_license bap:files) ++
        if(registry, do: [], else: ~w(bap:publication bap:source_tree_sha256)),
      "guest properties"
    )

    ensure!(
      p["bap:scope"] == @normal_scope and
        p["bap:lock_entry_sha256"] == identity["lock_entry_sha256"] and
        embedded!(p["bap:source"]) == source and
        embedded!(p["bap:features"]) == identity["features"],
      "component full identity/features"
    )

    declared = p["bap:declared_license"]
    normalized = normalize_license!(declared)

    ensure!(
      c["licenses"] == [%{"expression" => normalized}] and
        p["bap:selected_license"] == license_choice!(declared, source),
      "SPDX distributor choice"
    )

    if registry do
      ensure!(
        c["purl"] == "pkg:cargo/" <> identity["name"] <> "@" <> identity["version"] and
          c["hashes"] == [%{"alg" => "SHA-256", "content" => source["checksum"]}],
        "registry purl/checksum"
      )
    else
      ensure!(
        p["bap:publication"] == "unpublished-local-crate" and
          p["bap:source_tree_sha256"] == record["source_tree_sha256"],
        "unpublished local identity"
      )
    end
  end

  defp rust_component!(c, r) do
    shape!(c, ~w(type bom-ref name version licenses properties), "compiler library component")

    ensure!(
      c["type"] == "framework" and c["name"] == "Rust standard library" and
        c["version"] == r["compiler"]["release"] and
        c["licenses"] == [
          %{
            "license" => %{
              "name" => "Compiler-provided library notice set; see retained upstream texts"
            }
          }
        ],
      "compiler notice component"
    )

    p = properties!(c)
    shape!(p, ~w(bap:scope bap:target_libraries_sha256 bap:files), "compiler properties")

    ensure!(
      p["bap:scope"] == @rust_scope and
        p["bap:target_libraries_sha256"] == r["compiler"]["target_libraries_sha256"],
      "compiler library provenance"
    )
  end

  defp entries!(root, folder, mode, c, entries) do
    ensure!(is_list(entries) and entries != [], "nonempty retained file list")
    props = properties!(c)
    compiler = c["type"] == "framework"
    source = if compiler, do: nil, else: embedded!(props["bap:source"])

    Enum.each(entries, fn entry ->
      shape!(entry, ~w(path sha256 upstream purpose), "retained file")
      digest!(entry["sha256"])
      relative!(entry["path"])
      up = entry["upstream"]
      ensure!(is_map(up) and is_binary(up["file"]), "retained upstream provenance")
      relative!(up["file"])

      manifest_source =
        if compiler,
          do: nil,
          else:
            if(source["kind"] == "path", do: source["path"] <> "/Cargo.toml", else: "Cargo.toml")

      manifest = up["file"] == manifest_source

      suffix =
        cond do
          manifest -> ".toml"
          String.ends_with?(up["file"], ".html") -> ".html"
          true -> ".txt"
        end

      base =
        if compiler,
          do: "licenses/rust-library",
          else: "licenses/" <> c["name"] <> "/" <> props["bap:lock_entry_sha256"]

      ensure!(
        entry["path"] == base <> "/" <> entry["sha256"] <> suffix,
        "content-addressed retained filename"
      )

      ensure!(
        entry["purpose"] == if(manifest, do: "manifest", else: "license"),
        "retained purpose"
      )

      ensure!(
        hash_file!(safe_file!(folder, entry["path"])) == entry["sha256"],
        "retained file digest"
      )

      provenance!(root, mode, c, source, entry)
    end)

    names = Enum.map(entries, & &1["upstream"]["file"])
    ensure!(length(Enum.uniq(names)) == length(names), "duplicate upstream file identity")

    if compiler do
      ensure!(
        "share/doc/rust/COPYRIGHT-library.html" in names,
        "compiler copyright notice omitted"
      )
    else
      manifests = Enum.filter(entries, &(&1["purpose"] == "manifest"))

      ensure!(
        length(manifests) == 1 and Enum.any?(entries, &(&1["purpose"] == "license")),
        "package manifest/license coverage"
      )

      projection = package_fields!(File.read!(safe_file!(folder, hd(manifests)["path"])))

      ensure!(
        projection["name"] == c["name"] and projection["version"] == c["version"] and
          projection["license"] == props["bap:declared_license"],
        "retained package scalar identity/license"
      )

      if source["kind"] == "path",
        do: ensure!(projection["publish"] === false, "local publication declaration")
    end
  end

  defp provenance!(root, mode, c, source, entry) do
    up = entry["upstream"]

    cond do
      c["type"] == "framework" ->
        shape!(up, ~w(kind file), "compiler file provenance")

        ensure!(
          up["kind"] == "rust-distribution" and String.starts_with?(up["file"], "share/doc/rust/"),
          "compiler file scope"
        )

      source["kind"] == "registry" ->
        shape!(up, ~w(kind file archive_sha256 package version), "registry file provenance")

        ensure!(
          up["kind"] == "cargo-registry-archive" and up["archive_sha256"] == source["checksum"] and
            up["package"] == c["name"] and up["version"] == c["version"],
          "locked archive provenance"
        )

      source["kind"] == "path" ->
        shape!(up, ~w(kind file), "local file provenance")
        ensure!(up["kind"] == "repository", "local provenance kind")

        ensure!(
          String.starts_with?(up["file"], source["path"] <> "/") or
            up["file"] == "sdks/rust/LICENSE",
          "local provenance path"
        )

        if mode == :repository,
          do:
            ensure!(
              hash_file!(safe_file!(root, up["file"])) == entry["sha256"],
              "local retained source bytes"
            )
    end
  end

  defp graph!(entries, components, artifact, guest_root, rust_ref) do
    nodes = unique_map!(entries, "ref", "dependency")

    ensure!(
      Enum.sort(Map.keys(nodes)) == Enum.sort([artifact | Map.keys(components)]),
      "SBOM graph node roster"
    )

    ensure!(
      Enum.map(entries, & &1["ref"]) == Enum.sort(Map.keys(nodes)),
      "sorted dependency graph"
    )

    Enum.each(nodes, fn {_ref, node} ->
      shape!(node, ~w(ref dependsOn), "dependency node")
      sorted_strings!(node["dependsOn"], false, "dependency targets")

      ensure!(
        Enum.all?(node["dependsOn"], &Map.has_key?(components, &1)),
        "unknown dependency target"
      )
    end)

    ensure!(
      nodes[artifact]["dependsOn"] == Enum.sort([guest_root, rust_ref]) and
        nodes[rust_ref]["dependsOn"] == [],
      "SBOM root dependencies"
    )

    ensure!(
      reachable(nodes[artifact]["dependsOn"], nodes, MapSet.new()) ==
        MapSet.new(Map.keys(components)),
      "SBOM disconnected graph"
    )
  end

  defp reachable([], _nodes, seen), do: seen

  defp reachable([ref | rest], nodes, seen) do
    if MapSet.member?(seen, ref),
      do: reachable(rest, nodes, seen),
      else: reachable(nodes[ref]["dependsOn"] ++ rest, nodes, MapSet.put(seen, ref))
  end

  def notices(payload) do
    props = properties!(payload["metadata"])

    lines = [
      "Third-party notices for bounded_authority_verifier.wasm",
      "",
      "Module SHA-256: " <> props["bap:module_sha256"],
      "Complete release record SHA-256: " <> props["bap:release_record_sha256"],
      "",
      "Scope: resolved normal Cargo guest dependency closure. Surviving LTO instructions are not separately measured. The Rust library component retains the compiler-provided library notice set; its exact linked archive members are not measured.",
      ""
    ]

    lines =
      Enum.reduce(payload["components"], lines, fn c, acc ->
        p = properties!(c)
        acc = acc ++ [c["name"] <> " " <> c["version"], "Scope: " <> p["bap:scope"]]

        acc =
          if Map.has_key?(p, "bap:publication"),
            do:
              acc ++
                [
                  "Source: " <> embedded!(p["bap:source"])["path"] <> " (unpublished local crate)",
                  "Source tree SHA-256: " <> p["bap:source_tree_sha256"]
                ],
            else: acc

        acc =
          if Map.has_key?(p, "bap:declared_license"),
            do:
              acc ++
                [
                  "Declared license: " <> p["bap:declared_license"],
                  "Selected distributor choice: " <> p["bap:selected_license"]
                ],
            else: acc

        acc ++
          Enum.map(embedded!(p["bap:files"]), fn e ->
            "  " <>
              e["path"] <> "  SHA-256 " <> e["sha256"] <> "  upstream " <> e["upstream"]["file"]
          end) ++ [""]
      end)

    Enum.join(lines, "\n") <> "\n"
  end

  def license_choice!(value, %{"kind" => "path"}) do
    ensure!(value == "Apache-2.0", "local license declaration")
    value
  end

  def license_choice!(value, _source), do: license_choice!(value)

  def license_choice!(value) do
    normalized = normalize_license!(value)
    tokens = Regex.scan(~r/[A-Za-z0-9][A-Za-z0-9.+-]*|[()]/, normalized) |> List.flatten()
    ensure!(Regex.replace(~r/\s+/, normalized, "") == Enum.join(tokens), "SPDX expression tokens")
    {choice, rest} = license_or(tokens)
    ensure!(rest == [] and is_binary(choice), "SPDX has no permitted distributor choice")
    choice
  end

  defp normalize_license!(v) do
    ensure!(is_binary(v) and String.trim(v) != "", "license declaration")
    v |> String.replace("/", " OR ") |> String.split() |> Enum.join(" ")
  end

  defp license_or(tokens) do
    {left, rest} = license_and(tokens)
    license_or_tail(left, rest)
  end

  defp license_or_tail(left, ["OR" | tail]) do
    {right, rest} = license_and(tail)
    license_or_tail(left || right, rest)
  end

  defp license_or_tail(left, rest), do: {left, rest}

  defp license_and(tokens) do
    {left, rest} = license_atom(tokens)
    license_and_tail(left, rest)
  end

  defp license_and_tail(left, ["AND" | tail]) do
    {right, rest} = license_atom(tail)
    choice = if left && right, do: left <> " AND " <> right, else: nil
    license_and_tail(choice, rest)
  end

  defp license_and_tail(left, rest), do: {left, rest}

  defp license_atom(["(" | tail]) do
    {choice, rest} = license_or(tail)

    case rest do
      [")" | remaining] -> {choice, remaining}
      _ -> raise "SPDX unclosed group"
    end
  end

  defp license_atom([name, "WITH", exception | tail])
       when name not in ["AND", "OR", "WITH", ")"] and
              exception not in ["AND", "OR", "WITH", "(", ")"],
       do: {nil, tail}

  defp license_atom([name | tail]) when name not in ["AND", "OR", "WITH", ")", "("],
    do: {if(name in ["Apache-2.0", "MIT", "BSD-3-Clause"], do: name, else: nil), tail}

  defp license_atom(_tokens), do: raise("SPDX operand required")

  # Narrow scalar projection of the actual retained Cargo [package] tables.
  # Full TOML/archive/resolver acceptance remains the real builder's obligation.
  defp package_fields!(text) do
    {fields, _active, quote} =
      Enum.reduce(String.split(text, "\n"), {%{}, false, nil}, &package_line/2)

    ensure!(
      quote == nil and Enum.all?(~w(name version license), &is_binary(fields[&1])),
      "retained package scalar fields"
    )

    fields
  end

  defp package_line(line, {fields, active, quote}) when is_binary(quote) do
    {fields, active, if(String.contains?(line, quote), do: nil, else: quote)}
  end

  defp package_line(line, {fields, active, nil}) do
    trimmed = String.trim(line)

    cond do
      String.starts_with?(trimmed, "#") -> {fields, active, nil}
      String.starts_with?(trimmed, "[") -> {fields, trimmed == "[package]", nil}
      not active -> {fields, active, nil}
      true -> package_assignment(line, fields)
    end
  end

  defp package_assignment(line, fields) do
    case Regex.run(~r/\A\s*(name|version|license|publish)\s*=\s*(.*?)\s*\z/, line) do
      [_, key, raw] ->
        ensure!(not Map.has_key?(fields, key), "duplicate retained package scalar")
        value = toml_scalar!(key, raw)
        {Map.put(fields, key, value), true, nil}

      _ ->
        delimiter =
          cond do
            String.contains?(line, "\"\"\"") -> "\"\"\""
            String.contains?(line, String.duplicate("'", 3)) -> String.duplicate("'", 3)
            true -> nil
          end

        open = delimiter && rem(length(String.split(line, delimiter)) - 1, 2) == 1
        {fields, true, if(open, do: delimiter, else: nil)}
    end
  end

  defp toml_scalar!("publish", raw) do
    cond do
      Regex.match?(~r/\Afalse(?:\s*#.*)?\z/, raw) -> false
      Regex.match?(~r/\Atrue(?:\s*#.*)?\z/, raw) -> true
      true -> :other_publish_declaration
    end
  end

  defp toml_scalar!(_key, raw) do
    case Regex.run(~r/\A("(?:[^"\\]|\\.)*"|'[^']*')(?:\s*#.*)?\z/, raw) do
      [_, <<39, _::binary>> = literal] ->
        binary_part(literal, 1, byte_size(literal) - 2)

      [_, literal] ->
        value = :json.decode(literal)
        ensure!(is_binary(value), "retained TOML basic string")
        value

      _ ->
        raise "unsupported retained package scalar spelling"
    end
  end

  defp corpora!(root, mode, corpora) do
    ensure!(
      Enum.all?(
        Map.keys(@mapped) ++ @shipped ++ [@maximum_fixture, @archive_fixture],
        &Map.has_key?(corpora, &1)
      ),
      "recorded required corpus roster"
    )

    Enum.each(corpora, fn {path, expected} ->
      mapped =
        cond do
          mode == :repository -> path
          Map.has_key?(@mapped, path) -> @mapped[path]
          String.starts_with?(path, "priv/conformance/") -> path
          path in [@maximum_fixture, @archive_fixture] -> nil
          true -> raise "unmapped package corpus provenance"
        end

      if mapped,
        do: ensure!(hash_file!(safe_file!(root, mapped)) == expected, "corpus digest: #{path}")
    end)
  end

  defp sources!(root, r) do
    if File.exists?(Path.join(root, ".git")) do
      {paths, 0} =
        System.cmd(
          "git",
          ["-C", root, "ls-tree", "-r", "--name-only", r["source_commit"], "--"] ++ @source_roots,
          stderr_to_stdout: true
        )

      manifest =
        paths
        |> String.split("\n", trim: true)
        |> Enum.reject(&("target" in Path.split(&1)))
        |> Enum.sort()
        |> Enum.map(fn path ->
          {bytes, 0} =
            System.cmd("git", ["-C", root, "show", r["source_commit"] <> ":" <> path],
              stderr_to_stdout: true
            )

          sha(bytes) <> "  " <> path <> "\n"
        end)
        |> IO.iodata_to_binary()

      ensure!(sha(manifest) == r["source_tree_sha256"], "committed source manifest mismatch")
    end

    ensure!(
      manifest_hash!(root, @source_roots) == r["source_tree_sha256"],
      "source_tree_sha256 mismatch"
    )

    ensure!(
      manifest_hash!(root, @wrapper_roots) == r["wrapper_schema_sha256"],
      "wrapper_schema_sha256 mismatch"
    )

    ensure!(
      hash_file!(safe_file!(root, "sdks/rust/Cargo.lock")) == r["guest_lock_sha256"],
      "guest_lock_sha256 mismatch"
    )

    ensure!(
      hash_file!(safe_file!(root, "sdks/rust/wasm/host/Cargo.lock")) == r["host_lock_sha256"],
      "host_lock_sha256 mismatch"
    )
  end

  defp manifest_hash!(root, starts) do
    paths =
      Enum.flat_map(starts, fn relative ->
        path = Path.join(root, relative)
        ensure!(File.exists?(path), "missing repository source: #{relative}")
        source_files(root, relative)
      end)
      |> Enum.uniq()
      |> Enum.sort()

    ensure!(paths != [], "empty repository source manifest")

    sha(
      Enum.map(paths, fn relative ->
        [hash_file!(Path.join(root, relative)), "  ", relative, "\n"]
      end)
    )
  end

  defp source_files(root, relative) do
    if "target" in Path.split(relative) do
      []
    else
      case File.lstat!(Path.join(root, relative)).type do
        :regular ->
          ensure!(not String.contains?(relative, ["\n", "\r"]), "unrepresentable source path")
          [relative]

        :directory ->
          File.ls!(Path.join(root, relative))
          |> Enum.flat_map(&source_files(root, relative <> "/" <> &1))

        _ ->
          []
      end
    end
  end

  defp roster!(folder, files) do
    ensure!(length(files) == length(Enum.uniq(files)), "duplicate expected bundle file")
    allowed = MapSet.new(files)
    directories = MapSet.new(Enum.flat_map(files, &parent_paths/1))
    actual = walk_bundle(folder, "", allowed, directories)
    ensure!(Enum.sort(actual) == files, "bundle file roster differs")
  end

  defp parent_paths(path) do
    case Path.dirname(path) do
      "." -> []
      parent -> [parent | parent_paths(parent)]
    end
  end

  defp walk_bundle(folder, relative, files, directories) do
    File.ls!(Path.join(folder, relative))
    |> Enum.flat_map(fn name ->
      item = if relative == "", do: name, else: relative <> "/" <> name
      path = Path.join(folder, item)

      case File.lstat!(path).type do
        :regular ->
          ensure!(MapSet.member?(files, item), "unexpected bundle entry: #{item}")
          [item]

        :directory ->
          ensure!(MapSet.member?(directories, item), "unexpected bundle directory: #{item}")
          walk_bundle(folder, item, files, directories)

        _ ->
          raise "nonregular/symlink bundle entry: #{item}"
      end
    end)
  end

  defp safe_file!(root, relative) do
    relative!(relative)
    parts = Path.split(relative)

    Enum.reduce(Enum.drop(parts, -1), root, fn part, parent ->
      next = Path.join(parent, part)
      directory!(next)
      next
    end)

    path = Path.join(root, relative)
    regular!(path)
    path
  end

  defp relative!(path) do
    ensure!(
      is_binary(path) and path != "" and String.valid?(path) and
        not String.contains?(path, ["\\", "\n", "\r", <<0>>]) and Path.type(path) == :relative and
        Enum.all?(String.split(path, "/"), &(&1 not in ["", ".", ".."])),
      "unsafe relative artifact path"
    )

    path
  end

  defp directory!(path),
    do: ensure!(File.lstat!(path).type == :directory, "non-directory/symlink path: #{path}")

  defp regular!(path),
    do: ensure!(File.lstat!(path).type == :regular, "nonregular/symlink file: #{path}")

  defp hash_file!(path) do
    regular!(path)

    File.open!(path, [:read, :binary], fn io ->
      hash_stream(io, :crypto.hash_init(:sha256))
      |> :crypto.hash_final()
      |> Base.encode16(case: :lower)
    end)
  end

  defp hash_stream(io, context) do
    case IO.binread(io, 65_536) do
      :eof -> context
      bytes when is_binary(bytes) -> hash_stream(io, :crypto.hash_update(context, bytes))
      {:error, reason} -> raise "file hash read failed: #{inspect(reason)}"
    end
  end

  defp properties!(value) do
    entries = value["properties"]
    map = unique_map!(entries, "name", "property")
    ensure!(Enum.map(entries, & &1["name"]) == Enum.sort(Map.keys(map)), "sorted properties")

    Map.new(map, fn {name, entry} ->
      shape!(entry, ~w(name value), "property entry")
      ensure!(is_binary(entry["value"]), "property string value")
      {name, entry["value"]}
    end)
  end

  defp unique_map!(values, key, label) do
    ensure!(is_list(values), "#{label} list")

    Enum.reduce(values, %{}, fn value, acc ->
      ensure!(
        is_map(value) and is_binary(value[key]) and not Map.has_key?(acc, value[key]),
        "duplicate/invalid #{label} identity"
      )

      Map.put(acc, value[key], value)
    end)
  end

  defp shape!(value, keys, label),
    do: ensure!(is_map(value) and Enum.sort(Map.keys(value)) == Enum.sort(keys), "#{label} shape")

  defp strings!(value, nonempty, label),
    do:
      ensure!(
        is_list(value) and (not nonempty or value != []) and Enum.all?(value, &is_binary/1),
        "#{label} strings"
      )

  defp sorted_strings!(value, nonempty, label) do
    strings!(value, nonempty, label)
    ensure!(value == Enum.sort(Enum.uniq(value)), "#{label} sorted/unique")
  end

  defp positive?(value), do: is_integer(value) and value > 0

  defp digest!(value),
    do:
      ensure!(is_binary(value) and Regex.match?(~r/\A[0-9a-f]{64}\z/, value), "SHA-256 identity")

  defp ascii?(value), do: Enum.all?(:binary.bin_to_list(value), &(&1 < 128))
  defp sha(bytes), do: :crypto.hash(:sha256, bytes) |> Base.encode16(case: :lower)
  defp ensure!(condition, cause), do: if(condition, do: :ok, else: raise(cause))
end

BoundedAuthorityProtocol.WasmVerifierCheck.main(System.argv())
