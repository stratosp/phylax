# Compliance self-assessment

Phylax is assessed against the **Australian Signals Directorate (ASD) Information
security manual (ISM)**, chapter *Guidelines for software development*, December 2026
edition: <https://www.cyber.gov.au/ism/2026-12/guidelines-for-software-development>.

This is a **self-assessment**, not a formal IRAP assessment or certification. The ISM is
applied through risk management; this record shows which controls Phylax meets, with
evidence, and what is planned.

## Files

| File | What it is |
| --- | --- |
| `ism-software-development.csv` | Every control in the chapter: status, evidence, gap or action, target milestone |

A working copy with a summary sheet and status filters is kept as a Claude Sheet:
<https://claude.ai/artifact/5ji7EK1Kar94HptXnhVF5Z>. **The CSV in this folder is the
record of truth**; update the sheet from it, not the other way round.

## Status values

| Status | Meaning |
| --- | --- |
| Met | Implemented, with evidence in the repository or GitHub settings |
| Partly met | Some of the control is in place; the action column says what is missing |
| Planned | Not yet relevant at this stage; scheduled for the milestone shown |
| Gap | Relevant now and not in place |
| Accepted risk | Deliberately not implemented for a one-person project, with the reason |
| Not applicable | Covers something Phylax does not do (web, mobile or AI features, network APIs) |

## Summary (assessed 9 December 2026)

135 controls: 45 met, 19 partly met, 15 planned, 4 gaps, 4 accepted risks, 48 not
applicable. Of the 87 applicable controls, 52% are met.

The four gaps:

| Control | Gap | Target |
| --- | --- | --- |
| ISM-1238 | No threat model | Before M1 work starts |
| ISM-2039 | Threat model review cycle | Each milestone |
| ISM-2053 | No uninstall and data-removal guidance | M5 |
| ISM-2218 | CI runners have unrestricted outbound network access | M1 |

Owner actions that move controls to "Met" without code: enable GitHub private
vulnerability reporting (ISM-1616), require approval for outside collaborators' workflow
runs (ISM-2212), add "secret scanning" to the required status checks (ISM-2214), and
confirm two-factor authentication on the owner account (ISM-1422).

## Keeping it current

- A pull request that changes a control's status updates its CSV row in the same PR
  (`AGENTS.md`, "Security and compliance").
- Re-assess the whole chapter at each milestone exit, and when ASD publishes a new ISM
  edition (quarterly). Note the edition and date above.
- Control wording is summarised from the ISM. ASD's text is authoritative.
