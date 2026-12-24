#!/usr/bin/env bash
# run.sh NAME IMAGE - prove the role on a fresh container:
#   1. the checker FAILS on the untouched image (so it really checks something)
#   2. the playbook applies cleanly
#   3. a second run changes nothing (idempotent)
#   4. the checker PASSES afterwards
set -euo pipefail

name="${1:?usage: run.sh NAME IMAGE}"
image="${2:?usage: run.sh NAME IMAGE}"
cd "$(dirname "$0")/.."

docker rm -f "$name" > /dev/null 2>&1 || true
docker run -d --name "$name" --hostname "$name" "$image" sleep infinity > /dev/null
trap 'docker rm -f "$name" > /dev/null 2>&1 || true' EXIT

# Ansible needs Python on the target; minimal Ubuntu images do not have it
docker exec "$name" sh -c 'command -v python3 > /dev/null || { apt-get update -qq && DEBIAN_FRONTEND=noninteractive apt-get install -y -qq python3 > /dev/null; }'
docker cp scripts/check_hardening.sh "$name":/usr/local/sbin/check_hardening.sh

echo "== 1. Before hardening: the checker must find problems"
if docker exec "$name" bash /usr/local/sbin/check_hardening.sh --container; then
  echo "the checker passed on an untouched image, so it is not checking anything" >&2
  exit 1
fi

echo "== 2. Apply the role"
ansible-playbook -i tests/inventory.yml site.yml --limit "$name"

echo "== 3. Apply it again: nothing may change"
log=$(mktemp)
ansible-playbook -i tests/inventory.yml site.yml --limit "$name" | tee "$log"
grep -Eq "^${name} +: ok=[0-9]+ +changed=0 +unreachable=0 +failed=0" "$log" || {
  echo "the second run changed something: the role is not idempotent" >&2
  exit 1
}

echo "== 4. After hardening: every check must pass"
docker exec "$name" bash /usr/local/sbin/check_hardening.sh --container
