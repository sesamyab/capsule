# Sesamy Capsule test vectors

Static known-answer vectors owned by Sesamy, shared by every Capsule
implementation (the JS publisher in `packages/capsule-server`, and the PHP
port). They are written once and never regenerated in CI: a change to an
expected value is a change to what pages a publisher produces, so it needs a
deliberate edit and a review.

## `period-keys-v1.json`

The period keys a Capsule DCA v1 publisher derives from its `periodKeySecret`.
Two publishers that agree on these bytes produce pages whose period keys a
reader can reuse across both.

The construction is the canonical construction of the DCA chain-key profile
(`dca-construction-chain-keys`, `docs/spec-profile--chain-keys.md` section 6
upstream), with `chainsPerDay` fixed at 1 (one chain window per UTC day). The
publisher hands out only the period keys, never chain keys.

```json
{
  "format": "sesamy-period-keys-v1",
  "construction": "dca-construction-chain-keys",
  "chainsPerDay": 1,
  "periodKeySecret": "<32 bytes, unpadded base64url>",
  "cases": [
    { "periodMinutes": 60, "accessGroup": "premium", "t": "251023T2200", "periodKey": "<16 bytes, hex>" }
  ]
}
```

- `periodKeySecret` is the publisher's 32-byte key-derivation secret.
- Each case is one period key: the period length in minutes, the access
  group, the period label `t` (`YYMMDDTHHMM`, the UTC start of the period)
  and the expected 16-byte key in lowercase hex.
- The cases cover periods of 60 and 15 minutes, two access groups, and the
  UTC day boundary (`251023T2300` to `251024T0000`), where the chain window
  changes. Periods of 5 minutes reach the longest chain (288 positions, the
  terminal at `2355`), and periods of 1440 minutes the shortest (one position
  per window, the root chain key itself).

A page rendered at instant `t` carries the period keys for `t` and for the
next period, so rendering at each label in turn reaches every case.

The 5- and 1440-minute cases were added later: their values are what
`createDcaPublisher` seals, opened through the test-only reference issuer and
checked against the same independent implementation. The other values were
computed with an implementation of the construction written
from the specification
(`packages/capsule-server/src/__tests__/support/dca-v1.ts`, checked against the
upstream chain-key primitive vectors) and are asserted against what
`createDcaPublisher` actually seals by
`packages/capsule-server/src/__tests__/dca-v1-period-key-vectors.test.ts`.
