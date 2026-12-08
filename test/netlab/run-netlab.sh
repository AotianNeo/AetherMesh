#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/../.." && pwd)"

# Auto-select active Docker context (prefer orbstack on macOS if default socket is offline).
DOCKER_ARGS=()
if [[ -n "${NETLAB_DOCKER_CONTEXT:-}" ]]; then
  DOCKER_ARGS=(--context "${NETLAB_DOCKER_CONTEXT}")
elif ! docker info >/dev/null 2>&1; then
  if DOCKER_HOST= docker --context orbstack info >/dev/null 2>&1; then
    unset DOCKER_HOST
    DOCKER_ARGS=(--context orbstack)
    export NETLAB_DOCKER_CONTEXT="orbstack"
  fi
fi

ARCH_RAW="$(docker ${DOCKER_ARGS[@]+"${DOCKER_ARGS[@]}"} info --format '{{.Architecture}}')"
case "${ARCH_RAW}" in
  aarch64|arm64) TARGET_ARCH="arm64" ;;
  x86_64|amd64)  TARGET_ARCH="amd64" ;;
  *)
    echo "[netlab] unsupported Docker engine architecture: ${ARCH_RAW}" >&2
    exit 1
    ;;
esac

echo "[netlab] Docker context=${NETLAB_DOCKER_CONTEXT:-default} arch=${TARGET_ARCH}"
mkdir -p "${SCRIPT_DIR}/bin"

echo "[netlab] building static linux/${TARGET_ARCH} aethermesh & aethermesh-router (-tags router)..."
(
  cd "${REPO_ROOT}"
  CGO_ENABLED=0 GOOS=linux GOARCH="${TARGET_ARCH}" go build -trimpath -ldflags="-s -w" \
    -o "${SCRIPT_DIR}/bin/aethermesh" ./cmd/aethermesh
  CGO_ENABLED=0 GOOS=linux GOARCH="${TARGET_ARCH}" go build -tags router -trimpath -ldflags="-s -w" \
    -o "${SCRIPT_DIR}/bin/aethermesh-router" ./cmd/aethermesh-router
)

ls -lh "${SCRIPT_DIR}/bin/aethermesh" "${SCRIPT_DIR}/bin/aethermesh-router"

echo "[netlab] running L2 Docker complex-networking acceptance suite..."
(
  cd "${REPO_ROOT}"
  exec go test -v -count=1 -tags netlab -timeout 6m ./test/netlab "$@"
)
