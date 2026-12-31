defmodule QueryProjectionEngine.MixProject do
  use Mix.Project

  def project do
    [
      app: :query_projection_engine,
      version: "0.1.0",
      elixir: "== 1.20.2",
      elixirc_paths: if(Mix.env() == :test, do: ["test/support"], else: []),
      deps: [
        {:bounded_authority_protocol, path: "../.."},
        {:absinthe, "~> 1.12"},
        {:mix_audit, "~> 2.1", only: [:dev, :test], runtime: false}
      ]
    ]
  end
end
