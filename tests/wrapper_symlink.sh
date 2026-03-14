#!/bin/sh
set -eu

BUILD_DIR="${1:-build}"
SOURCE_DIR="${2:-.}"
LINK_DIR="${BUILD_DIR}/wrapper-link-test"

mkdir -p "${LINK_DIR}"
ln -sf "${SOURCE_DIR}/vault" "${LINK_DIR}/vault"

HELP_OUTPUT="$("${LINK_DIR}/vault" --wrapper-help)"
printf '%s\n' "${HELP_OUTPUT}" | grep -F "default: ${SOURCE_DIR}/data)"
