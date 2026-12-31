# IANA name templates

These files describe each protocol name in the form that the IANA registries use. Read them if you
need the claim or media-type fields for a name. None of these names is registered with IANA.

- `jwt-claims.json` and `jwt-claims.md` cover the `ba_*` JWT claims.
- `media-types.json` and `media-types.md` cover the `application/ba-*+jwt` media types.

Entries marked `active` belong to a published profile. Entries marked `reserved` are held for a
later profile and verifiers reject them.

A media type is not the wire `typ`. For example, a grant carries `typ: "ba+cap"` and its media type
is `application/ba-cap+jwt`.

The JSON files are the source. The Markdown pages are edited with them, and the specification check
compares names, statuses, and purposes with the [registries](../registries.md).
