#!/usr/bin/env bash
set -euo pipefail

container="latticeve-postgres-it-$$"
image="${LATTICEVE_TEST_POSTGRES_IMAGE:-postgres@sha256:526f86d93c6ea08fd3f1fe5605650cacc781b2c6013169a0ad8f42c7d3d84f32}"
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
		-U latticeve_test -d latticeve_disposable_test >/dev/null 2>&1; then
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
LATTICEVE_TEST_DATABASE_URL="postgres://latticeve_test@127.0.0.1:${port}/latticeve_disposable_test?sslmode=disable" \
	go test ./internal/database -run '^TestMigrateAndReadyPostgres$' -count=1
