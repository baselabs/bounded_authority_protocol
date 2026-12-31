# Formal-analysis companions

- `attacker-model.md` defines the attacker, properties P1-P4, and symbolic assumptions; pinned to
  the spec Doc-Revision (spec-facts rule 8).
- `proverif/bap-core.pv` contains the stateless-core model (ProVerif 2.05). Every verifier step
  carries its REQ id; the CI harness pins the critical annotations.
- `expected-summary.txt` contains the frozen RESULT lines used as the non-regression diff target.
- `FINDINGS.md` is the findings ledger. Every finding carries exactly one terminal disposition:
  `refuted`, `documented`, or `escalated`. An escalated finding is reported through
  SECURITY.md and blocks a release until resolved.

Re-run locally: `scripts/run_formal.sh` (or `mix formal`), with ProVerif 2.05 on PATH
(`opam install proverif.2.05`).

The model does not cover chain and archive ordering.
