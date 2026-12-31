# Cross-surface fixture contract

This contract defines the test fixtures that show one query produces one request digest on every
surface and in every language. Implementers of query projection need it.

REQ-CROSS-SURFACE-mapping: A fixture names a host-owned operation and registered document identity. The document fixes all nonselected arguments. Its selected schema-coerced argument and normalized selection paths map into the canonical typed request alongside the document identity. Route input members merge into the root and fields maps to selections; ToolCall.prepare returns those arguments directly; QueryProjection.project supplies the selected argument and selections. Enumeration source descriptors become public-name strings.

REQ-CROSS-SURFACE-engine: Integer, nonintegral float, enumeration, filled default and custom-scalar cases originate in the real pinned Absinthe engine. The custom scalar coerces doc7 to descriptor:DOC7 through an explicit scalar-to-string mapping. A changed variable under the same document identity changes the digest. No engine or transport inference is added to verifier runtime code.

REQ-CROSS-SURFACE-compatibility: The existing query corpus index and observation file are unchanged. Every language compares the same independent expected digests. The new index pins all fixture files; the profile pins the new engine observation file.
