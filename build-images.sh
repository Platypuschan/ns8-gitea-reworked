#!/bin/bash

#
# Copyright (C) 2023 Nethesis S.r.l.
# SPDX-License-Identifier: GPL-3.0-or-later
#

set -Eeuo pipefail

images=()
repobase="${REPOBASE:-ghcr.io/platypuschan}"
reponame="gitea-reworked"

# Keep runtime images pinned: upgrades are reviewed and tested through Renovate PRs.
# PostgreSQL: runtime/postgres/Containerfile (upstream image plus Alpine security
# updates), built by the postgres-runtime workflow and pinned here by digest.
postgres_image="ghcr.io/platypuschan/gitea-reworked-runtime/postgres@sha256:4976b668619b7c7a964de0bddcbdd72e15d44977fc4de41491937432e708b4b7"
gitea_image="docker.gitea.com/gitea:28.5.0"
node_image="docker.io/library/node:26.15.1-slim"

container="$(buildah from scratch)"
nodebuilder=""
source_stage=""

cleanup() {
    buildah rm -f "${container}" >/dev/null 2>&1 || true
    if [[ -n "${nodebuilder}" ]]; then
        buildah rm -f "${nodebuilder}" >/dev/null 2>&1 || true
    fi
    if [[ -n "${source_stage}" ]]; then
        rm -rf "${source_stage}"
    fi
}
trap cleanup EXIT

echo "Pulling the pinned Node.js build image..."
nodebuilder="$(buildah from -v "${PWD}:/usr/src:Z" "${node_image}")"

echo "Building static UI files..."
buildah run \
    --workingdir=/usr/src/ui \
    "${nodebuilder}" \
    sh -c "npm install --global corepack && corepack enable && yarn install --immutable && yarn build"

source_stage="$(mktemp -d)"
tar --exclude='__pycache__' --exclude='*.pyc' --exclude='*.pyo' -C imageroot -cf "$source_stage/imageroot.tar" .
buildah add "${container}" "$source_stage/imageroot.tar" /imageroot
buildah add "${container}" ui/dist /ui

buildah config --entrypoint=/ \
    --label="org.opencontainers.image.source=https://github.com/Platypuschan/ns8-gitea-reworked" \
    --label="org.opencontainers.image.revision=${GITHUB_SHA:-$(git rev-parse HEAD 2>/dev/null || echo unknown)}" \
    --label="org.nethserver.authorizations=traefik@node:routeadm node:fwadm,portsadm cluster:accountconsumer idp-reworked@any:clientadm" \
    --label="org.nethserver.tcp-ports-demand=2" \
    --label="org.nethserver.rootfull=0" \
    --label="org.nethserver.min-core=3.26.2" \
    --label="org.nethserver.images=${postgres_image} ${gitea_image}" \
    "${container}"

buildah commit "${container}" "${repobase}/${reponame}"
images+=("${repobase}/${reponame}")

if [[ -n "${CI:-}" ]]; then
    printf "images=%s\n" "${images[*],,}" >>"${GITHUB_OUTPUT}"
else
    printf "Publish the images with:\n\n"
    for image in "${images[@],,}"; do
        printf "  buildah push %s docker://%s:%s\n" "${image}" "${image}" "${IMAGETAG:-latest}"
    done
    printf "\n"
fi
