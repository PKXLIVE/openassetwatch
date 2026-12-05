#!/bin/sh
# Provision the file-backed secrets for docker-compose.control-tower.yml.
#
# Compose bind-mounts file secrets with their host owner and mode, so each
# consuming identity needs its own file:
#
#   postgres_password           PostgreSQL server (image user postgres, UID 999)
#   backend_database_password   backend and backend-migrate (UID 10001); same
#                               value, mounted there as postgres_password
#   admin_token                 backend and backend-migrate (UID 10001)
#   collector_token             backend and backend-migrate (UID 10001)
#
# Every file is mode 0400: readable by its consumer only, never by group or
# other. Run it once, as root inside the pinned PostgreSQL image (which
# defines the postgres user), with networking disabled:
#
#   docker run --rm --network none -v "$OAW_PRIVATE/secrets:/out" \
#     -v "$PWD/docker/control-tower/lab_secrets.sh:/lab_secrets.sh:ro" \
#     postgres:16@sha256:<pinned digest> sh /lab_secrets.sh /out
#
# It never prints a secret value and refuses to replace existing files.
set -eu

out=${1:?usage: lab_secrets.sh <output directory>}
umask 077

if [ "$(id -u)" != "0" ]; then
  echo "lab_secrets: run as root inside the pinned PostgreSQL image" >&2
  exit 2
fi
for name in postgres_password backend_database_password admin_token collector_token; do
  if [ -e "$out/$name" ]; then
    echo "lab_secrets: refusing to replace $out/$name" >&2
    exit 1
  fi
done

random_value() {
  # 32 random bytes as 43 URL-safe characters.
  head -c 32 /dev/urandom | base64 | tr '+/' '-_' | tr -d '=\n'
}

write_secret() {
  # write_secret <name> <owner> <value>
  printf '%s' "$3" > "$out/$1"
  chown "$2" "$out/$1"
  chmod 0400 "$out/$1"
}

database=$(random_value)
write_secret postgres_password postgres:postgres "$database"
write_secret backend_database_password 10001:10001 "$database"
write_secret admin_token 10001:10001 "$(random_value)"
write_secret collector_token 10001:10001 "$(random_value)"
unset database

echo "lab_secrets: wrote postgres_password (postgres), backend_database_password, admin_token and collector_token (UID 10001), mode 0400"
