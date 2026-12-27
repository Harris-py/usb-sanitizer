#!/usr/bin/env bash
# Download the YARA rule sets at the exact versions used on the original Pi.
set -euo pipefail
cd -- "$(dirname -- "${BASH_SOURCE[0]}")"
fetch() {
    local dir="rules/$1" url="$2" commit="$3"
    if [[ -e "$dir" ]]; then echo "$dir already exists; left unchanged."; return; fi
    git init -q "$dir"
    git -C "$dir" fetch -q --depth 1 "$url" "$commit"
    git -C "$dir" checkout -q FETCH_HEAD
    echo "$dir ready at $commit"
}
fetch community https://github.com/Yara-Rules/rules.git 0f93570194a80d2f2032869055808b0ddcdfb360
fetch signature-base https://github.com/Neo23x0/signature-base.git 2f2378d5ff5290a8d4d27a04de9f4b258f76fe0f
