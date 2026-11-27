# BridgeLens

Structural security and control risk assessment for protocols and bridges, as a GenLayer Intelligent Contract with a readable on-chain registry.

BridgeLens reads a protocol's public security or documentation page, extracts five facts as exact quotes, verifies each quote on the page, and computes LOW, MEDIUM or HIGH with a fixed point table. The language model never writes the verdict.

Deployed on GenLayer Studio at `0xd766F3ecd97254Cc5f3e11cd221b1e4a1B621dF8`.

Explorer: https://explorer-studio.genlayer.com/address/0xd766F3ecd97254Cc5f3e11cd221b1e4a1B621dF8

## The five facts and the points

| Field | 2 points | 1 point | 0 points |
| --- | --- | --- | --- |
| audits | 0 | 1 | 2 or more |
| bug bounty (max USD) | none | below 50,000 | 50,000 or more |
| timelock (hours) | none | below 48 | 48 or more |
| admin signers | single key or none | threshold below 3 | threshold 3 or more |
| upgradeability | - | upgradeable | immutable |

An unstated field costs 1 point. LOW is 0-2, MEDIUM is 3-4, HIGH is 5 or more. With fewer than 3 grounded fields the result is UNDETERMINED.

## Lifecycle

1. The owner adds an allowed https URL prefix.
2. Anyone registers a page under that prefix (`register_page`), optionally with an assurance deposit of 0-100 whole GEN.
3. Anyone calls `assess`. Validators agree on the rating.
4. During the challenge window anyone except the registrant can post a 2 GEN bond and a counter-evidence page under the same prefix (`challenge`). It wins only if the risk class changes.
5. `resolve_challenge` settles it. `finalize` closes an unchallenged item after the window.
6. Stale timers (`expire_item`, `cancel_challenge`) free stuck items. Money is paid out with `withdraw`.

## Compare and rank

- `get_compare(item_a, item_b)` for two FINAL items returns the safer one (or TIE), the score difference and a per-field table.
- `get_rank(project_ids)` orders projects by score, safest first.

## Methods

Write: `add_prefix`, `remove_prefix`, `register_page`, `assess`, `challenge`, `resolve_challenge`, `cancel_challenge`, `finalize`, `expire_item`, `withdraw`.

View: `get_params`, `get_rules`, `get_stats`, `list_prefixes`, `list_items`, `get_item`, `get_project`, `find_item`, `get_risk`, `meets_max_risk`, `get_compare`, `get_rank`, `get_balance`, `get_accounting`.

Constructor: `challenge_window_seconds`, `stale_after_seconds` (each 60 to 604800).

## Evidence

Fake pages in `evidence/`, served from `https://raw.githubusercontent.com/Mary1270/BridgeLens/main/evidence/`.

| File | Role | Result |
| --- | --- | --- |
| nimbus-bridge.txt | strong controls | LOW, 0 |
| atlas-bridge.txt | compare pair A | LOW, 1 |
| quartz-bridge.txt | borderline | LOW, 2 |
| ferro-bridge.txt | mixed controls | MEDIUM, 3 |
| bolt-bridge.txt | compare pair B | MEDIUM, 4 |
| zenith-bridge.txt | weak controls | HIGH, 9 |
| quartz-amendment.txt | cites quartz, removes the timelock | challenge upheld, MEDIUM, 3 |
| ferro-note.txt | cites ferro, adds an upgradeable proxy | challenge rejected, class stays MEDIUM |
| ferro-unlinked.txt | does not cite ferro | rejected, no anchor |

## Tests

Offline, no network. Needs only Python 3.

```
python -m unittest discover -s tests -p "test_*.py"
```

The suite uses the stub in `tests/genlayer_stub.py` and a fake model. It covers parsers, grounding, consensus, the challenge and money flows, an accounting invariant after every call, an exhaustive rule check, random fuzzing and a mutation check where every mutant must be killed. Set `BRIDGELENS_NO_MUTATION=1` to skip the mutation check.

## Files

- `contracts/bridgelens.py`: the contract
- `tests/`: tests and the stub
- `evidence/`: sample pages
- `ARCHITECTURE.md`: rules, consensus, state machine, limits
- `.github/workflows/ci.yml`: unpacks an uploaded zip and runs the tests

## License

MIT
