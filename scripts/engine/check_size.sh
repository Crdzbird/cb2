#!/usr/bin/env bash
# Stops when a file is larger than size_limits.txt allows for its name.
#
# usage: check_size.sh <name> <file>
set -euo pipefail
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
limit="$(awk -v name="$1" '$1 == name { print $2 }' "$HERE/size_limits.txt")"
size="$(wc -c < "$2" | tr -d ' ')"
if [[ -z "$limit" ]]; then
    echo "check_size.sh: no limit for $1 in size_limits.txt" >&2
    exit 1
fi
if ((size > limit)); then
    echo "check_size.sh: $1 is $size bytes, over the limit of $limit" >&2
    exit 1
fi
echo "$1: $size bytes (limit $limit)" >&2
