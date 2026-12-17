#!/bin/sh
# A stand-in for Vessel with the four calls `scourge work start` makes:
# spawn (runs the command in the background in --cwd with each --env set),
# wait --exited, list --all --label L --format json, and kill. State lives in
# $FAKE_VESSEL_STATE. Every call is appended to $FAKE_VESSEL_STATE/calls.
PATH=/usr/bin:/bin
state="$FAKE_VESSEL_STATE"
mkdir -p "$state"
printf '%s\n' "$*" >> "$state/calls"
command="$1"
shift
case "$command" in
spawn)
    name=""
    cwd="."
    label=""
    envs=""
    while [ "$#" -gt 0 ]; do
        case "$1" in
        --name) name="$2"; shift 2 ;;
        --cwd) cwd="$2"; shift 2 ;;
        --label) label="$2"; shift 2 ;;
        --timeout) shift 2 ;;
        --env) envs="$envs
$2"; shift 2 ;;
        --) shift; break ;;
        *) exit 2 ;;
        esac
    done
    printf '%s\n' "$label" > "$state/$name.label"
    (
        cd "$cwd" || exit 1
        printf '%s\n' "$envs" | while IFS= read -r pair; do
            [ -n "$pair" ] && printf 'export %s=%s\n' "${pair%%=*}" "'${pair#*=}'"
        done > "$state/$name.env"
        ( . "$state/$name.env"; exec "$@" ) > "$state/$name.out" 2>&1
        echo "$?" > "$state/$name.exit.tmp"
        mv "$state/$name.exit.tmp" "$state/$name.exit"
    ) < /dev/null > /dev/null 2>&1 &
    echo "$name"
    ;;
wait)
    names=""
    for arg in "$@"; do
        case "$arg" in --exited|-t|[0-9]*) ;; *) names="$names $arg" ;; esac
    done
    for name in $names; do
        tries=0
        while [ ! -f "$state/$name.exit" ] && [ "$tries" -lt 600 ]; do
            sleep 0.05
            tries=$((tries + 1))
        done
    done
    ;;
list)
    label="$3"
    printf '{"agents":['
    sep=""
    for file in "$state"/*.label; do
        [ -f "$file" ] || continue
        name=$(basename "$file" .label)
        [ "$(cat "$file")" = "$label" ] || continue
        code=$(cat "$state/$name.exit" 2>/dev/null || echo null)
        printf '%s{"id":"%s","state":"exited","exit_code":%s,"exit_reason":"normal"}' "$sep" "$name" "$code"
        sep=","
    done
    printf ']}\n'
    ;;
kill) ;;
*) exit 2 ;;
esac
