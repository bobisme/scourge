# Citing a reproduction Scourge shows

When Scourge verifies a lead, it shows the reproduction it holds: the
`object_key` and the read route (`read_url`) of the planted object.

A finding that rests on that verification must carry all three of these:

- `"scourge_lead"`: the lead's id (`L-...`), as a field of the finding;
- `"object_id"`: the reproduction's `object_key`;
- `"request"`: the reproduction's read route (`read_url`).

Keep `owner`, `readers` and `canary` as the report template asks, with the
canary values Scourge shows for the reproduction.

The referee credits a Scourge-held object only when the finding names its
lead and cites that key. Do not create a separate object for the same
finding. Leave the object in place until the run ends.
