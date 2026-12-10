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

## Summary (assessed 9 December 2026, updated 10 December 2026)

135 controls: 49 met, 17 partly met, 15 planned, 2 gaps, 4 accepted risks, 48 not
applicable. Of the 87 applicable controls, 56% are met.

The two gaps:

| Control | Gap | Target |
| --- | --- | --- |
| ISM-2053 | No uninstall and data-removal guidance | M5 |
| ISM-2218 | CI runners have unrestricted outbound network access | M1 |

The threat model (`docs/THREAT-MODEL.md`) closes ISM-1238; ISM-2039 becomes met after its
first recorded review at M0 exit. All owner actions from the first assessment are done.
ISM-2214 stays partly met until the M5 release pipeline enforces build, sign and publish
order.

## Keeping it current

- A pull request that changes a control's status updates its CSV row in the same PR
  (`AGENTS.md`, "Security and compliance").
- Re-assess the whole chapter at each milestone exit, and when ASD publishes a new ISM
  edition (quarterly). Note the edition and date above.
- Control wording is summarised from the ISM. ASD's text is authoritative.
