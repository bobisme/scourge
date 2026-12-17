#!/bin/sh
# A managed worker for `scourge work start` tests. $1 is the scourge binary;
# the last argument is the slice's handoff, the worker's only instruction.
# It keeps the handoff it was given, then records one lead on the first
# resource class its slice names, through the CLI.
PATH=/usr/bin:/bin
scourge="$1"
for handoff; do :; done
printf '%s' "$handoff" > "$WORKER_OUT/$AGENT.handoff"
printf '%s %s\n' "$AGENT" "$SCOURGE_WORKER_SLICE" > "$WORKER_OUT/$AGENT.env"
resources=$(printf '%s\n' "$handoff" | sed -n 's/^Slice  [0-9]* of [0-9]*  [0-9]* cell(s)  //p')
first=${resources%%,*}
case "$first" in
resource.*) ;;
*) exit 0 ;;
esac
property=$(printf '%s' "${first#resource.}" | tr - _)
exec "$scourge" --format json lead add "worker lead on $first" \
    --class web-authz/private-object-read --property "$property" \
    --slot other=bob --slot owner=alice > "$WORKER_OUT/$AGENT.lead"
