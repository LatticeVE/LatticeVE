#!/usr/bin/env bash
set -euo pipefail

container="latticeve-postgres-it-$$"
image="${LATTICEVE_TEST_POSTGRES_IMAGE:-postgres:19}"
context=$(docker context show)
endpoint=$(docker context inspect "$context" --format '{{ (index .Endpoints "docker").Host }}')
case "$endpoint" in
	unix://*) ;;
	*) echo "integration test requires a local Docker socket, got: $endpoint" >&2; exit 1 ;;
esac

cleanup() {
	docker stop "$container" >/dev/null 2>&1 || true
}
trap cleanup EXIT

docker info >/dev/null
docker run --detach --rm \
	--name "$container" \
	--publish 127.0.0.1::5432 \
	--env POSTGRES_DB=latticeve_disposable_test \
	--env POSTGRES_USER=latticeve_test \
	--env POSTGRES_HOST_AUTH_METHOD=trust \
	"$image" >/dev/null

ready=false
for _ in $(seq 1 60); do
	if docker exec "$container" pg_isready \
		-h 127.0.0.1 -U latticeve_test -d latticeve_disposable_test >/dev/null 2>&1; then
		ready=true
		break
	fi
	sleep 1
done
if [[ "$ready" != true ]]; then
	docker logs "$container"
	echo "disposable PostgreSQL did not become ready" >&2
	exit 1
fi

port=$(docker port "$container" 5432/tcp)
port=${port##*:}
docker exec "$container" createdb -U latticeve_test latticeve_local_access_disposable_test
docker exec "$container" createdb -U latticeve_test latticeve_upgrade_disposable_test
docker exec "$container" createdb -U latticeve_test latticeve_backups_disposable_test
docker exec "$container" createdb -U latticeve_test latticeve_ha_disposable_test
LATTICEVE_TEST_DATABASE_URL="postgres://latticeve_test@127.0.0.1:${port}/latticeve_disposable_test?sslmode=disable" \
LATTICEVE_TEST_LOCAL_ACCESS_DATABASE_URL="postgres://latticeve_test@127.0.0.1:${port}/latticeve_local_access_disposable_test?sslmode=disable" \
LATTICEVE_TEST_UPGRADE_DATABASE_URL="postgres://latticeve_test@127.0.0.1:${port}/latticeve_upgrade_disposable_test?sslmode=disable" \
LATTICEVE_TEST_BACKUPS_DATABASE_URL="postgres://latticeve_test@127.0.0.1:${port}/latticeve_backups_disposable_test?sslmode=disable" \
	go test ./internal/database -run '^(TestMigrateAndReadyPostgres|TestLocalAccessPostgres|TestIncrementalMigrationUpgradesPostgres|TestBackupsAndVMClonePostgres)$' -count=1
LATTICEVE_TEST_HA_DATABASE_URL="postgres://latticeve_test@127.0.0.1:${port}/latticeve_ha_disposable_test?sslmode=disable" \
	go test -count=1 -race ./internal/controller -run '^TestControllerHAFailoverPostgres$'
