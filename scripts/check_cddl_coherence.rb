#!/usr/bin/env ruby
# CDDL/corpus coherence (informative CDDL, CI job).
#
# Proves the informative CDDL summary (spec/cddl/bap-v1.cddl) stays coherent with the
# conformance corpus: every valid case's CDDL-covered artifact validates, and a fixed set of
# CDDL-expressible invalid exemplars rejects. The corpus remains the sole machine-checked
# authority; CDDL inexpressibility (duplicate names, exact canonical bytes, tagged
# integer/float distinction, binary framing) is out of scope BY DESIGN and recorded in the
# CDDL's header comment.

require "json"
require "base64"
require "cddl"

ROOT = File.expand_path("..", __dir__)
CORPUS = File.join(ROOT, "priv/conformance/v1/corpus")

CDDL_SOURCE = File.read(File.join(ROOT, "spec/cddl/bap-v1.cddl"))

# The gem validates against a grammar's FIRST rule; per-family parsers prepend a target rule.
PARSERS = {}
%w[bap-grant-payload bap-proof-payload bap-consumption-row bap-boundary-anchor-payload
   bap-key-transition-payload].each do |rule|
  PARSERS[rule] = CDDL::Parser.new("target = #{rule}\n" + CDDL_SOURCE)
end

def cddl_valid?(rule, data)
  result = PARSERS.fetch(rule).validate(data, false)
  !result.nil?
end

def b64u(str)
  return "" if str.nil? || str.empty?

  pad = str.length % 4 == 0 ? "" : "=" * (4 - str.length % 4)
  Base64.urlsafe_decode64(str + pad)
end

def compact_parts(compact)
  parts = compact.split(".")
  return nil unless parts.size == 3 && !parts[0].empty?

  head = JSON.parse(b64u(parts[0]))
  return nil unless head.is_a?(Hash)

  payload_text = b64u(parts[1])
  return [head, nil] if payload_text.empty?

  [head, JSON.parse(payload_text)]
rescue JSON::ParserError, ArgumentError
  nil
end

# ---- load corpus cases --------------------------------------------------------

cases = []
Dir[File.join(CORPUS, "cases/**/*.json")].sort.each do |path|
  file = JSON.parse(File.read(path))
  file["cases"].each { |c| cases << c }
end

valid = cases.select { |c| c.dig("expected", "verdict") == "valid" }

checked = 0
failures = []

# Grant/proof headers and payloads of every valid case carrying a compact.
valid.each do |c|
  input = c["input"]
  compact = input["compact"] || input["grant"] || input["proof"]
  next unless compact.is_a?(String)

  parts = compact_parts(compact)
  next unless parts

  header, payload = parts
  rule = case header.dig("typ")
         when "ba+cap" then "bap-grant-payload"
         when "dpop+jwt" then "bap-proof-payload"
         when "ba+chain-anchor" then "bap-boundary-anchor-payload"
         when "ba+key-transition" then "bap-key-transition-payload"
         else next
         end

  checked += 1
  failures << "#{c['id']}: #{rule} rejected" unless cddl_valid?(rule, payload)
end

# Consumption rows of every valid chain case carrying base64url rows.
valid.each do |c|
  rows = c.dig("input", "rows")
  next unless rows.is_a?(Array) && !rows.empty?

  rows.each_with_index do |row, i|
    decoded = JSON.parse(b64u(row))
    checked += 1
    failures << "#{c['id']}[#{i}]: row rejected" unless cddl_valid?("bap-consumption-row", decoded)
  rescue JSON::ParserError, ArgumentError
    failures << "#{c['id']}[#{i}]: row not decodable"
  end
end

raise "no valid cases exercised the CDDL (#{failures.join('; ')})" if checked.zero?

# ---- CDDL-expressible invalid exemplars must REJECT ---------------------------
#
# A PINNED list: each exemplar's violation is expressible in CDDL (a regexp or a closed member
# set the CDDL types). If the corpus evolves and renames one, this leg fails loudly instead of
# going vacuous; the pinned list is the non-vacuity proof.

REJECT_EXEMPLARS = {
  # htm carries a space (0x20 outside the printable-token range the CDDL regexp pins).
  "decode-proof-invalid-encoding-method-token" => :payload,
  # ba_inv is not a lowercase UUID (regexp).
  "decode-proof-invalid-encoding-invocation-not-uuid" => :payload,
  # nonce is present but empty (size bound 1..512).
  "decode-proof-invalid-encoding-nonce-empty" => :payload,
  # Protected header alg is "none" (closed header member set).
  "grant-decode-invalid-algorithm-none" => :header
}.freeze

by_id = cases.to_h { |c| [c["id"], c] }

REJECT_EXEMPLARS.each do |id, target|
  c = by_id[id]
  raise "reject exemplar #{id} missing from the corpus; re-pin the coherence leg" unless c

  parts = compact_parts(c["input"]["compact"])
  raise "reject exemplar #{id} carries no decodable compact" unless parts

  header, payload = parts
  if target == :header
    rule = header.dig("typ") == "dpop+jwt" ? "bap-proof-header" : "bap-grant-header"
    parser = CDDL::Parser.new("target = #{rule}\n" + CDDL_SOURCE)
    raise "#{id}: CDDL-expressible invalid header ACCEPTED" if parser.validate(header, false)
  elsif cddl_valid?(payload.key?("operations") ? "bap-grant-payload" : "bap-proof-payload", payload)
    raise "#{id}: CDDL-expressible invalid payload ACCEPTED"
  end
end

# Approval artifacts share one grammar, with a separate first rule per artifact.
approval_source = File.read(File.join(ROOT, "spec/cddl/bap-approval-document.cddl"))
approval_rules = {
  "document" => "approval-document",
  "answer" => "approval-answer",
  "inputs" => "approval-challenge-inputs",
  "content" => "effect-statement"
}.freeze

# Revision 2 documents have their own rule. The other artifacts are the same in both revisions.
approval_terms_rules = approval_rules.merge("document" => "approval-document-v2").freeze

(approval_rules.values | approval_terms_rules.values).each do |rule|
  PARSERS[rule] = CDDL::Parser.new("target = #{rule}\n" + approval_source)
end

approval_reject = {
  "approval-document" => {
    "profile" => "document",
    "doc-missing" => "document",
    "context-extra" => "document",
    "cap-boolean" => "document",
    "challenge-extra" => "inputs",
    "answer-extra" => "answer",
    "answer-wrong-profile" => "answer"
  },
  "effect-statement" => { "changed-member-extra" => "content" },
  "approval-document-v2" => {
    "profile" => "document",
    "doc-missing" => "document",
    "context-extra" => "document",
    "cap-boolean" => "document",
    "unknown-member" => "document",
    "terms-42-characters" => "document",
    "terms-44-characters" => "document",
    "terms-padded" => "document",
    "terms-null" => "document",
    "terms-missing" => "document",
    "revision-1" => "document",
    "revision-1-with-terms" => "document",
    "revision-3" => "document",
    "statement-changed-member-extra" => "content"
  }
}.freeze
approval_checked = Hash.new(0)
approval_seen = []
approval_reject.each do |profile, rejects|
  path = File.join(ROOT, "priv/conformance/application-profiles", profile, "cases.json")
  JSON.parse(File.read(path)).each do |c|
    terms = profile == "approval-document-v2" && !c.fetch("surface").start_with?("revision_1_")
    rules = terms ? approval_terms_rules : approval_rules
    if c.dig("expected", "verdict") == "valid"
      rules.each do |field, rule|
        next unless c.key?(field)

        value = field == "inputs" ? c[field] : JSON.parse(b64u(c[field]))
        approval_checked[rule] += 1
        failures << "#{c['id']}: #{rule} rejected" unless cddl_valid?(rule, value)
      end
    elsif (field = rejects[c["id"]])
      approval_seen << [profile, c["id"]]
      value = field == "inputs" ? c.fetch(field) : JSON.parse(b64u(c.fetch(field)))
      rule = rules.fetch(field)
      failures << "#{c['id']}: CDDL-expressible #{rule} ACCEPTED" if cddl_valid?(rule, value)
    end
  end
end

unless approval_checked.keys.sort == (approval_rules.values | approval_terms_rules.values).sort
  failures << "missing valid cases for an approval artifact rule"
end
unless approval_seen.sort == approval_reject.flat_map { |name, ids| [name].product(ids.keys) }.sort
  failures << "missing CDDL-expressible approval reject exemplar"
end

# The evidence archive grammar covers inventories and one page rule for every record kind.
archive_source = File.read(File.join(ROOT, "spec/cddl/bap-evidence-archive.cddl"))
%w[evidence-inventory evidence-record-page].each do |rule|
  PARSERS[rule] = CDDL::Parser.new("target = #{rule}\n" + archive_source)
end
archive = JSON.parse(
  File.read(File.join(ROOT, "priv/conformance/application-profiles/evidence-archive/cases.json"))
)
archive_checked = 0
archive_kinds = []
archive_reject = %w[
  shape-unknown-member shape-wrong-version shape-wrong-profile shape-empty-run shape-more-integer
  shape-parts-object shape-part-unknown-member shape-part-unknown-kind shape-parts-257
  missing-decision-verdict missing-segment_context-keys unknown-member wrong-version unknown-kind
  page-extra-member records-empty unknown-verdict code-upper context-major context-unit
  witness-class obligation-state verifier-open
].freeze
archive_seen = []
archive["cases"].each do |c|
  case c["operation"]
  when "generation"
    rule = "evidence-inventory"
    bytes = archive["generations"].fetch(c["generation"]).fetch("inventory")
  when "records"
    rule = "evidence-record-page"
    bytes = c.fetch("page")
  else next
  end

  name = c["id"].split("/", 2).last
  if c["expected"] == "valid"
    value = JSON.parse(b64u(bytes))
    archive_checked += 1
    archive_kinds << value["kind"] if value["kind"]
    failures << "#{c['id']}: #{rule} rejected" unless cddl_valid?(rule, value)
  elsif archive_reject.include?(name)
    archive_seen << name
    failures << "#{c['id']}: CDDL-expressible #{rule} ACCEPTED" if cddl_valid?(rule, JSON.parse(b64u(bytes)))
  end
end

failures << "missing a valid page for an evidence record kind" unless archive_kinds.uniq.size == 11
failures << "missing CDDL-expressible archive reject exemplar" unless archive_seen.sort == archive_reject.sort

if failures.any?
  warn "cddl coherence FAILED:\n  #{failures.join("\n  ")}"
  exit 1
end

puts "cddl coherence: ok valid=#{checked + approval_checked.values.sum + archive_checked} reject-exemplars=#{REJECT_EXEMPLARS.size + approval_seen.size + archive_seen.size}"
