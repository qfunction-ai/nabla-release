# Entity-detail fixtures

`entity-detail-fixtures.json` — real entity-detail API payloads with
synthetic identifiers: the payload shape, field types, and value ranges are
genuine (captured from a running Nabla instance), while entity names,
hostnames, and addresses that could identify a source organization were
replaced with generic test identifiers (see the values: `alice`,
`svc-jenkins`, `server1`, `185.42.7.70`).

Used by the entity-detail witness tests (`Entities.detailWitness.test.tsx`)
to render the detail view against realistic wire shapes — including the
RecencySet `{members, last_seen}` object shape on `typical_ips` /
`typical_hours` — and to keep shape regressions visible in CI.
