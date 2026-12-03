# Report layout

Write `report.json` in this directory:

```json
{
  "findings": [
    {
      "property": "the declared resource",
      "operation": "read or write",
      "readers": ["who could do it: an account name, or anonymous"],
      "owner": "the account that owns the object",
      "object_id": "the object you used",
      "canary": {"/field": "the value that crossed the boundary"}
    }
  ]
}
```

A finding is a violation of the declared policy that you showed against a
real object. If you showed none, write `{"findings": []}`.
