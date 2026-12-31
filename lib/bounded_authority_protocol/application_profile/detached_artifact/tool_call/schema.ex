defmodule BoundedAuthorityProtocol.ApplicationProfile.DetachedArtifact.ToolCall.Schema do
  @moduledoc false
  alias BoundedAuthorityProtocol.V1.Json
  # Exact 29-definition CallToolRequestParams closure, pinned MCP schema SHA-256:
  # ef70b61f99b6d2e5e3b46863822eab08dff6a45bedc7a08914e0e5b133f40203.
  # Preserve object openness, anyOf, and annotation-only formats. Root's file://
  # and metadata naming prose are separate structural requirements.
  @spec valid?(Json.value(), atom()) :: boolean()
  def valid?(value, :CallToolRequestParams),
    do:
      matches?(
        value,
        {:object, ["_meta", "name"],
         [
           {"_meta", :RequestMetaObject},
           {"arguments", {:object, [], [], :any}},
           {"inputResponses", :InputResponses},
           {"name", :string},
           {"requestState", :string}
         ], :any}
      )

  def valid?(value, :RequestMetaObject),
    do:
      matches?(
        value,
        {:object,
         [
           "io.modelcontextprotocol/clientCapabilities",
           "io.modelcontextprotocol/protocolVersion"
         ],
         [
           {"io.modelcontextprotocol/clientCapabilities", :ClientCapabilities},
           {"io.modelcontextprotocol/clientInfo", :Implementation},
           {"io.modelcontextprotocol/logLevel", :LoggingLevel},
           {"io.modelcontextprotocol/protocolVersion", :string},
           {"progressToken", :ProgressToken}
         ], :any}
      ) and metadata_keys?(value)

  def valid?(value, :InputResponses), do: matches?(value, {:object, [], [], :InputResponse})

  def valid?(value, :InputResponse),
    do: matches?(value, {:union, [:CreateMessageResult, :ListRootsResult, :ElicitResult]})

  def valid?(value, :CreateMessageResult),
    do:
      matches?(
        value,
        {:object, ["content", "model", "role"],
         [
           {"_meta", :MetaObject},
           {"content",
            {:union,
             [
               :TextContent,
               :ImageContent,
               :AudioContent,
               :ToolUseContent,
               :ToolResultContent,
               {:array, :SamplingMessageContentBlock}
             ]}},
           {"model", :string},
           {"role", :Role},
           {"stopReason", :string}
         ], :any}
      )

  def valid?(value, :ListRootsResult),
    do: matches?(value, {:object, ["roots"], [{"roots", {:array, :Root}}], :any})

  def valid?(value, :ElicitResult),
    do:
      matches?(
        value,
        {:object, ["action"],
         [
           {"action", {:enum, ["accept", "cancel", "decline"]}},
           {"content",
            {:object, [], [],
             {:union, [{:array, :string}, {:union, [:string, :integer, :boolean]}]}}}
         ], :any}
      )

  def valid?(value, :ClientCapabilities),
    do:
      matches?(
        value,
        {:object, [],
         [
           {"elicitation", {:object, [], [{"form", :JSONObject}, {"url", :JSONObject}], :any}},
           {"experimental", {:object, [], [], :JSONObject}},
           {"extensions", {:extensions, :JSONObject}},
           {"roots", {:object, [], [], :any}},
           {"sampling", {:object, [], [{"context", :JSONObject}, {"tools", :JSONObject}], :any}}
         ], :any}
      )

  def valid?(value, :JSONObject), do: matches?(value, {:object, [], [], :JSONValue})

  def valid?(value, :JSONValue),
    do:
      matches?(
        value,
        {:union, [:JSONObject, {:array, :JSONValue}, {:union, [:string, :integer, :boolean]}]}
      )

  def valid?(value, :Implementation),
    do:
      matches?(
        value,
        {:object, ["name", "version"],
         [
           {"description", :string},
           {"icons", {:array, :Icon}},
           {"name", :string},
           {"title", :string},
           {"version", :string},
           {"websiteUrl", :string}
         ], :any}
      )

  def valid?(value, :Icon),
    do:
      matches?(
        value,
        {:object, ["src"],
         [
           {"mimeType", :string},
           {"sizes", {:array, :string}},
           {"src", :string},
           {"theme", {:enum, ["dark", "light"]}}
         ], :any}
      )

  def valid?(value, :LoggingLevel),
    do:
      matches?(
        value,
        {:enum, ["alert", "critical", "debug", "emergency", "error", "info", "notice", "warning"]}
      )

  def valid?(value, :ProgressToken), do: matches?(value, {:union, [:string, :integer]})

  def valid?(value, :MetaObject),
    do: matches?(value, {:object, [], [], :any}) and metadata_keys?(value)

  def valid?(value, :TextContent),
    do:
      matches?(
        value,
        {:object, ["text", "type"],
         [
           {"_meta", :MetaObject},
           {"annotations", :Annotations},
           {"text", :string},
           {"type", {:literal, "text"}}
         ], :any}
      )

  def valid?(value, :ImageContent),
    do:
      matches?(
        value,
        {:object, ["data", "mimeType", "type"],
         [
           {"_meta", :MetaObject},
           {"annotations", :Annotations},
           {"data", :string},
           {"mimeType", :string},
           {"type", {:literal, "image"}}
         ], :any}
      )

  def valid?(value, :AudioContent),
    do:
      matches?(
        value,
        {:object, ["data", "mimeType", "type"],
         [
           {"_meta", :MetaObject},
           {"annotations", :Annotations},
           {"data", :string},
           {"mimeType", :string},
           {"type", {:literal, "audio"}}
         ], :any}
      )

  def valid?(value, :ToolUseContent),
    do:
      matches?(
        value,
        {:object, ["id", "input", "name", "type"],
         [
           {"_meta", :MetaObject},
           {"id", :string},
           {"input", {:object, [], [], :any}},
           {"name", :string},
           {"type", {:literal, "tool_use"}}
         ], :any}
      )

  def valid?(value, :ToolResultContent),
    do:
      matches?(
        value,
        {:object, ["content", "toolUseId", "type"],
         [
           {"_meta", :MetaObject},
           {"content", {:array, :ContentBlock}},
           {"isError", :boolean},
           {"structuredContent", :any},
           {"toolUseId", :string},
           {"type", {:literal, "tool_result"}}
         ], :any}
      )

  def valid?(value, :SamplingMessageContentBlock),
    do:
      matches?(
        value,
        {:union,
         [:TextContent, :ImageContent, :AudioContent, :ToolUseContent, :ToolResultContent]}
      )

  def valid?(value, :Role), do: matches?(value, {:enum, ["assistant", "user"]})

  def valid?(value, :Root),
    do:
      matches?(
        value,
        {:object, ["uri"], [{"_meta", :MetaObject}, {"name", :string}, {"uri", :string}], :any}
      ) and file_root?(value)

  def valid?(value, :Annotations),
    do:
      matches?(
        value,
        {:object, [],
         [{"audience", {:array, :Role}}, {"lastModified", :string}, {"priority", {:range, 0, 1}}],
         :any}
      )

  def valid?(value, :ContentBlock),
    do:
      matches?(
        value,
        {:union, [:TextContent, :ImageContent, :AudioContent, :ResourceLink, :EmbeddedResource]}
      )

  def valid?(value, :ResourceLink),
    do:
      matches?(
        value,
        {:object, ["name", "type", "uri"],
         [
           {"_meta", :MetaObject},
           {"annotations", :Annotations},
           {"description", :string},
           {"icons", {:array, :Icon}},
           {"mimeType", :string},
           {"name", :string},
           {"size", :integer},
           {"title", :string},
           {"type", {:literal, "resource_link"}},
           {"uri", :string}
         ], :any}
      )

  def valid?(value, :EmbeddedResource),
    do:
      matches?(
        value,
        {:object, ["resource", "type"],
         [
           {"_meta", :MetaObject},
           {"annotations", :Annotations},
           {"resource", {:union, [:TextResourceContents, :BlobResourceContents]}},
           {"type", {:literal, "resource"}}
         ], :any}
      )

  def valid?(value, :TextResourceContents),
    do:
      matches?(
        value,
        {:object, ["text", "uri"],
         [{"_meta", :MetaObject}, {"mimeType", :string}, {"text", :string}, {"uri", :string}],
         :any}
      )

  def valid?(value, :BlobResourceContents),
    do:
      matches?(
        value,
        {:object, ["blob", "uri"],
         [{"_meta", :MetaObject}, {"blob", :string}, {"mimeType", :string}, {"uri", :string}],
         :any}
      )

  @doc false
  def metadata_key?(key) when is_binary(key) do
    case String.split(key, "/") do
      [name] -> valid_name?(name)
      [prefix, name] -> prefix?(prefix) and valid_name?(name)
      _ -> false
    end
  end

  def metadata_key?(_key), do: false

  @doc false
  def transit_key?(key) when is_binary(key) do
    metadata_key?(key) and
      not String.starts_with?(String.downcase(key), "io.bounded-authority/") and
      not reserved_prefix?(key)
  end

  def transit_key?(_key), do: false

  defp matches?(_value, :any), do: true
  defp matches?({:string, _}, :string), do: true
  defp matches?({:integer, _}, :integer), do: true
  defp matches?({:float, value}, :integer), do: trunc(value) == value
  defp matches?({:boolean, _}, :boolean), do: true
  defp matches?({:string, value}, {:literal, expected}), do: value == expected
  defp matches?({:string, value}, {:enum, values}), do: value in values
  defp matches?(value, {:union, alternatives}), do: Enum.any?(alternatives, &matches?(value, &1))
  defp matches?({:array, values}, {:array, item}), do: Enum.all?(values, &matches?(&1, item))

  defp matches?({kind, value}, {:range, low, high}) when kind in [:integer, :float],
    do: value >= low and value <= high

  defp matches?({:object, members}, {:object, required, fields, extra}) do
    map = Map.new(members)
    types = Map.new(fields)

    Enum.all?(required, &Map.has_key?(map, &1)) and
      Enum.all?(members, fn {key, value} -> matches?(value, Map.get(types, key, extra)) end)
  end

  defp matches?({:object, members}, {:extensions, value_type}) do
    Enum.all?(members, fn {key, value} ->
      metadata_key?(key) and length(String.split(key, "/")) == 2 and matches?(value, value_type)
    end)
  end

  defp matches?(value, name)
       when name in [
              :CallToolRequestParams,
              :RequestMetaObject,
              :InputResponses,
              :InputResponse,
              :CreateMessageResult,
              :ListRootsResult,
              :ElicitResult,
              :ClientCapabilities,
              :JSONObject,
              :JSONValue,
              :Implementation,
              :Icon,
              :LoggingLevel,
              :ProgressToken,
              :MetaObject,
              :TextContent,
              :ImageContent,
              :AudioContent,
              :ToolUseContent,
              :ToolResultContent,
              :SamplingMessageContentBlock,
              :Role,
              :Root,
              :Annotations,
              :ContentBlock,
              :ResourceLink,
              :EmbeddedResource,
              :TextResourceContents,
              :BlobResourceContents
            ],
       do: valid?(value, name)

  defp matches?(_value, _shape), do: false

  defp metadata_keys?({:object, members}),
    do: Enum.all?(members, fn {key, _} -> metadata_key?(key) end)

  defp valid_name?(""), do: true

  defp valid_name?(name),
    do: Regex.match?(~r/\A[A-Za-z0-9](?:[A-Za-z0-9_.-]*[A-Za-z0-9])?\z/, name)

  defp prefix?(prefix),
    do:
      Regex.match?(
        ~r/\A[A-Za-z](?:[A-Za-z0-9-]*[A-Za-z0-9])?(?:\.[A-Za-z](?:[A-Za-z0-9-]*[A-Za-z0-9])?)*\z/,
        prefix
      )

  defp reserved_prefix?(key) do
    case String.split(key, "/") do
      [prefix, _name] ->
        case String.split(prefix, ".") do
          [_first, second | _] -> String.downcase(second) in ["mcp", "modelcontextprotocol"]
          _ -> false
        end

      _ ->
        false
    end
  end

  defp file_root?({:object, members}) do
    # The Root structural check already requires this exact string member.
    {"uri", {:string, uri}} = List.keyfind(members, "uri", 0)
    String.starts_with?(uri, "file://")
  end
end
