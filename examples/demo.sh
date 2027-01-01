#!/usr/bin/env bash
# A safe, self-contained demo: everything happens in a temporary folder.
set -eu
demo=$(mktemp -d)
export CANUNDO_HOME="$demo/store"
mkdir -p "$demo/shop/src" && cd "$demo/shop"
echo "print('checkout works')" > src/checkout.py
echo "API_KEY=fake-demo-key" > .env
say() { printf '\n\033[1m$ %s\033[0m\n' "$*"; }
cu() { say "canundo $*"; canundo "$@" || true; }

cu init
cu check "rm -rf src"
cu check "git push --force"
cu check "rm -rf /"
cu run --yes -- rm -rf src
cu undo --yes
say "cat src/checkout.py"; cat src/checkout.py
cu drill
cu stats
echo; echo "demo folder: $demo"
