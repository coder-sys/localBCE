# Consolidated request to the RightRail maintainer (sent 2026-12-03)

Sent by the owner to the RightRail maintainer on 2026-12-03. Not sent by Claude. The text below is the owner's, saved
as the owner pasted it on 2026-12-03 and not edited. Whether it was answered is recorded in `LOG.md`.

```text
localBCE on RightRail: where we are, and what we need from you

What works today

We're on e5d0f36b plus your own axiom-pin fix (from merge 69dec25d), and everything builds and tests green. Last week we ran 13 localBCE claims through your pinned gate_engine (its hash equals your pin), with test keys. Every outcome matched what we predicted beforehand.

In four of them RightRail was stricter than localBCE, which approved all four:

member missing from the enrollment feed: HOLD
repeat of an already paid claim: ANSWERED as a duplicate
service date in the future: HUMAN_REVIEW
death feed 104 days old: HUMAN_REVIEW, stale

Also built on our side, all outside your files:

Eligibility pack for rule set v2. Reasons 26, 27 and 28, with an aid table of five codes. It has 43 cases and 28 mutants, and it's checked through ruleset_admit with test keys.
RRELIG01 extract writer. It reproduces your three golden files byte for byte, and your independent verifier accepts its output.
Claim adapter. It turns a localBCE claim into a payment line and maps the decision back.

What blocks us, most important first

The engine's eligibility read. runnable is false for every v2 record because the engine doesn't carry elRead, so our pack can't run in a gate. Are you building that, and when? Is there anything you'd like from us for it, such as cases or a pull request?
Benefit level. Reasons 24 and 25 are refused at admission (NOSOURCE) because the ELIG fact has no benefit level. Our eligibility rule tests one. Is a benefit-level field planned, and in which layout version?
Links file. You said reasons 24–28 can't reach the links file until the 4-byte reasons field widens. As we read tailsOf in Engine3/HLinks.lean, a record is refused only when its mask is 2^32 or more, so bits 24–28 would fit. Is there another limit we haven't read?
Malformed aid codes. aidClass gives class 3 to both an unlisted code and a malformed one. We'd like an unlisted code to hold and a malformed one to go to review. Would you accept a separate class for malformed codes?
Base commit. e5d0f36b fails the build on 17 stale axiom pins under Lean 4.36, and your fix landed after it. Should we stay on e5d0f36b plus that fix, or move to a later commit you consider stable?

The remaining rules

None of them can be written as a pack today. For each, tell us whether you'll build it, whether we may build it and send a pull request, or whether it's out of scope.

localBCE rule	What RightRail would need
Share of cost	A share-of-cost fact (amount, met or not, month), reason numbers, a node to read it, and the engine's read
Disability determination	A determination fact or field, a node, a reason number
Provider enrollment and type	A provider roster, provider type data, lookup nodes, reason numbers
Billing codes and units	Code and limit tables in the record, nodes that read procedure and units, reason numbers
Physician certification	A certification fact, how it links to a line, a node, a reason number

Our suggested order is share of cost together with benefit level, then disability determination, then providers, then billing codes, then certification.

Smaller things

Two test fixes are ready as a pull request against trunk: an order-dependent test in test_right_rail_gate_decide.py, and a deep-nesting case in the canonical JSON test that never raised on current Python. I'll open it.
test_engine3_facts_scale fails on a laptop with mixed fast and slow cores. The ratios were 3.8 to 5.0 against a limit of 3.0. This is reported only; we changed nothing.
SQLite. Four tests need SQLite 3.53.1, which no stock Python ships. Which Python and SQLite build is the reference?
A real shadow run. Ours used test keys and bound no one. What would you need from us to run it against a real tenant setup?
```
