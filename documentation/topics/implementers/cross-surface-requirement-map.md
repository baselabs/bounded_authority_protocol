# Cross-surface requirement map

This map connects each requirement in [the specification](../../../spec/bap-cross-surface.md) to the checks that
cover it. Implementers use it to find the cases for one requirement.

| Requirement | Evidence |
|---|---|
| REQ-CROSS-SURFACE-mapping | six cases through route mapping, ToolCall.prepare and QueryProjection.project in four languages; three mapping mutations |
| REQ-CROSS-SURFACE-engine | actual Absinthe capture, custom-scalar coercion and same-document changed-variable relation |
| REQ-CROSS-SURFACE-compatibility | pinned prior query index and observation file; independent cross-surface index |
