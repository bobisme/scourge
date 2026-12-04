-- Every lead-scoped read selects a lead's events by `lead_id`: the history in
-- `show` and `lead_detail`, and the objection counts in every lead listing.
-- Without an index each of those is a scan of the whole table, so a listing of
-- N leads did N full scans. With 10,000 leads and 12,200 events `next` took
-- about 22 s (M2.9.2 benchmark, evals/performance/). The index orders a lead's
-- events by `id`, the order every reader returns them in.
CREATE INDEX lead_events_by_lead ON lead_events (lead_id, id);
