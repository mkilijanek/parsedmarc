#!/bin/sh
# Exercise the real CLI configuration loader with disposable inputs and no network.
set -eu
cd "$(dirname "$0")/.."
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
mkdir "$work/ini" "$work/secrets"
cp docker-compose.yml "$work/"
cp ini/parsedmarc.ini.example "$work/ini/parsedmarc.ini"
printf '%s\n' 'dummy%secret' > "$work/secrets/msgraph_client_secret.txt"
chmod 644 "$work/secrets/msgraph_client_secret.txt"
cd "$work"
cat > compose.override.yml <<'YAML'
services:
  parsedmarc:
    network_mode: none
YAML
export TENANT_ID=test-tenant CLIENT_ID=test-client MAILBOX=test@example.invalid
export GRAPH_URL=https://graph.microsoft.com
export PARSEDMARC_IMAGE=${1:-parsedmarc:local}
compose_test() {
  docker compose -p "graph-test-$$" -f docker-compose.yml -f compose.override.yml "$@"
}
compose_test config -q
if MAILBOX='' compose_test config -q 2>/dev/null; then
  echo 'Empty MAILBOX was accepted' >&2
  exit 1
fi
compose_test run --rm --no-deps --pull never -T --entrypoint python parsedmarc - <<'PY'
from argparse import Namespace
from parsedmarc.cli import _load_config, _parse_config

opts = Namespace()
_parse_config(_load_config("/home/parsedmarc/ini/parsedmarc.ini"), opts)
assert opts.graph_auth_method == "ClientSecret"
assert opts.graph_client_id == "test-client"
assert opts.graph_tenant_id == "test-tenant"
assert opts.graph_mailbox == "test@example.invalid"
assert opts.graph_client_secret == "dummy%secret"
assert opts.graph_url == "https://graph.microsoft.com"
assert opts.mailbox_watch and opts.mailbox_test and not opts.mailbox_delete
print("Graph configuration and secret loaded")
PY
