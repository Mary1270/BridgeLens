# BridgeLens architecture

BridgeLens is a single GenLayer Intelligent Contract (`contracts/bridgelens.py`). It turns the public security or documentation page of a protocol or bridge into a structural control-risk rating (LOW, MEDIUM, HIGH) and keeps the result in a readable on-chain registry.

## Who decides what

| Step | Decided by |
| --- | --- |
| Which sentences on the page describe the five facts | The language model, as exact quotes copied from the page |
| Whether a quote really appears on the page | The contract (word and number boundaries, length 3-200) |
| What a quote means (number of audits, payout, hours, threshold) | Deterministic parsers in the contract |
| The score and the risk class | The contract, with the fixed point table below |

The model never writes a verdict. A model flag that contradicts its own quote can never lower the score.

## The five facts

| Field | What is read |
| --- | --- |
| audits | number of independent audits |
| bounty | maximum bug bounty payout in USD |
| timelock | delay before admin actions take effect, in hours |
| signers | admin control: single key, or a multisig threshold |
| upgradeability | immutable, upgradeable, or unstated |

## Point table

| Field | 2 points | 1 point | 0 points |
| --- | --- | --- | --- |
| audits | 0 audits | 1 audit | 2 or more |
| bounty | no bounty | below $50,000 | $50,000 or more |
| timelock | none | below 48 hours | 48 hours or more |
| signers | single key or none | threshold below 3 | threshold 3 or more |
| upgradeability | - | upgradeable | immutable |

- A field that is unstated (no grounded quote) costs 1 point.
- Total score is the sum, 0 to 9.
- LOW is 0-2, MEDIUM is 3-4, HIGH is 5 or more.
- If fewer than 3 fields are grounded on the page, the result is UNDETERMINED and nothing is stored as a rating.

The same numbers are exposed by `get_rules`.

## Grounding

1. Every quote must be copied from the page. The contract normalizes case, whitespace and the curly apostrophe, then searches for the quote with boundaries: it must not start or end inside a larger word or number. "5%" cannot be cut out of "25%", and "50,000" cannot be cut out of "250,000".
2. Quotes shorter than 3 or longer than 200 characters are dropped.
3. Parsers handle negations ("no bug bounty"), zero values ("0 audits", "timelock of 0 hours"), number words ("three audits"), ranges, multipliers (k, million), units (minutes to weeks), and negated words such as "not immutable".
4. When a quote mixes terms, the parser keeps the conservative reading. A page that says "no bounty for low severity, up to $100,000 for critical" is read by the nearest cue to the field term.
5. A flag that contradicts its quote is ignored for scoring. Wrong flags can only keep a field at or above its honest point value.

## Consensus

`assess` and `resolve_challenge` call `gl.vm.run_nondet_unsafe(leader, validator)` with module-level functions that capture only plain strings.

- The leader fetches the page, asks the model for quotes and flags, grounds them and rates.
- Each validator fetches the page itself, repeats the extraction, and compares the consensus key: status, all five bands, score and risk class.
- The validator also re-checks every quote of the leader on its own page copy and re-derives the rating from those quotes.
- The contract never stores the leader's rating. It rebuilds it from the verified quotes with `_clean_raw` and `_rate_raw`. Extra keys a leader adds to its answer are dropped.
- Failure reasons come from a fixed list, so a leader cannot write free text into storage.

## State machine

```
REGISTERED --assess--> RATED --finalize (after window)--> FINAL
    |                    |
    | 3 failed attempts  +--challenge--> CHALLENGED --resolve_challenge--> FINAL (upheld or rejected)
    | or expire_item                          |                       \--> RATED (undetermined, bond refunded, window reopened)
    v                                         +--cancel_challenge (stale)--> RATED (bond refunded, window reopened)
  UNRATED
```

- `register_page(url, project)` binds the URL to the longest owner-approved prefix it sits under. The prefix is stored on the item.
- `assess` may be called by anyone, at most 3 attempts. After 3 failed attempts, or after the stale timer, the item becomes UNRATED and the assurance is credited back.
- `challenge(item, counter_url)` needs a 2 GEN bond, a counter URL under the item's stored prefix, and a different account than the registrant. The counter page must cite the item URL.
- A challenge wins only if merging the counter evidence changes the risk class. The challenger then gets the bond and the assurance deposit, and the item is closed with the revised rating. Otherwise the registrant gets the bond and the assurance, and the original rating stands.
- An undetermined or stale challenge refunds the bond and restores the remaining window. The window can be reopened at most 2 times; after that the original deadline stays.
- `finalize` closes a RATED item after its window and credits the assurance to the registrant.

## Compare and rank

- `get_compare(item_a, item_b)`: both items must be FINAL. It returns the safer item id (or TIE), the score difference, and a per-field table with each side's band, value and points.
- `get_rank(project_ids)`: a list of project ids or item ids separated by commas, spaces or semicolons. FINAL items are ordered by score, safest first. Equal scores share a rank and keep a stable order. Unknown and not-final entries are listed separately. At most 20 ids are read; `truncated` says if more were given.

## Money

All payable methods (`register_page`, `challenge`) never raise on bad input. They refund the value to the sender's pull-payment balance and return a `REJECTED:` reason. Funds leave the contract only through `withdraw`.

Invariant, checked by the tests after every call:

`contract balance == total balances + total bonds + total assurance`

`get_accounting` reports the three totals, the obligations and the contract balance.

| Constant | Value |
| --- | --- |
| BOND_GEN | 2 |
| MAX_ASSURANCE_GEN | 100 (whole GEN only) |
| MAX_ATTEMPTS | 3 |
| MAX_REOPENS | 2 |
| MAX_RECORDS | 500 |
| MAX_QUOTE | 200 |
| MAX_PAGE | 12000 characters read |
| windows | 60 to 604800 seconds |

## Trust assumptions and known limits

- A single dishonest leader cannot change a rating: validators repeat the extraction on their own page copy and must agree on the key.
- A dishonest validator majority could drop a worst-band quote and so lower one field from 2 points to 1 (an unstated field costs 1). It cannot invent a quote that is not on the page.
- The rating describes what the page states, not the real state of the protocol. A page that hides facts gets an unstated penalty, not a verdict.
- Only the first 12,000 characters of a page are read.
- The parsers are conservative and English only. Unusual phrasing is treated as unstated.
- The owner controls which URL prefixes are allowed. Counter evidence must sit under the prefix stored on the item at registration.
