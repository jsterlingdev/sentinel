#!/bin/sh
# Apply database migrations before starting the server. Fails fast if the database is
# unreachable or a migration fails, so a broken schema never serves traffic.
set -eu
sentinel-server migrate
exec "$@"
