#!/bin/sh
set -eu

BUILD_DIR="${1:-build}"
BIN="${BUILD_DIR}/vault"
DB="${BUILD_DIR}/smoke-vault.db"

rm -f "${DB}"

export VAULT_MASTER_PASSWORD="test-master-password"
export VAULT_ENTRY_PASSWORD="test-entry-password"

"${BIN}" --db "${DB}" --master-password-env VAULT_MASTER_PASSWORD init
"${BIN}" --db "${DB}" --master-password-env VAULT_MASTER_PASSWORD add github -u alice --note "work account" --entry-password-env VAULT_ENTRY_PASSWORD

LIST_OUTPUT="$("${BIN}" --db "${DB}" --master-password-env VAULT_MASTER_PASSWORD list)"
printf '%s\n' "${LIST_OUTPUT}" | grep -q '^github$'

GET_OUTPUT="$("${BIN}" --db "${DB}" --master-password-env VAULT_MASTER_PASSWORD get github)"
printf '%s\n' "${GET_OUTPUT}" | grep -q '^Service: github$'
printf '%s\n' "${GET_OUTPUT}" | grep -q '^Username: alice$'
printf '%s\n' "${GET_OUTPUT}" | grep -q '^Password: \[hidden; pass --show-password to reveal\]$'
printf '%s\n' "${GET_OUTPUT}" | grep -q '^Note: work account$'

SHOW_OUTPUT="$("${BIN}" --db "${DB}" --master-password-env VAULT_MASTER_PASSWORD get github --show-password)"
printf '%s\n' "${SHOW_OUTPUT}" | grep -q '^Password: test-entry-password$'

export VAULT_ENTRY_PASSWORD="replaced-password"
"${BIN}" --db "${DB}" --master-password-env VAULT_MASTER_PASSWORD set github --username alice --note "rotated" --entry-password-env VAULT_ENTRY_PASSWORD

UPDATED_OUTPUT="$("${BIN}" --db "${DB}" --master-password-env VAULT_MASTER_PASSWORD get github --show-password)"
printf '%s\n' "${UPDATED_OUTPUT}" | grep -q '^Password: replaced-password$'
printf '%s\n' "${UPDATED_OUTPUT}" | grep -q '^Note: rotated$'

"${BIN}" --db "${DB}" --master-password-env VAULT_MASTER_PASSWORD remove github

EMPTY_LIST="$("${BIN}" --db "${DB}" --master-password-env VAULT_MASTER_PASSWORD list)"
[ -z "${EMPTY_LIST}" ]

export VAULT_ENTRY_PASSWORD="restored-password"
"${BIN}" --db "${DB}" --master-password-env VAULT_MASTER_PASSWORD add github -u alice --entry-password-env VAULT_ENTRY_PASSWORD
export VAULT_ENTRY_PASSWORD="gmail-password"
"${BIN}" --db "${DB}" --master-password-env VAULT_MASTER_PASSWORD add gmail -u bob --entry-password-env VAULT_ENTRY_PASSWORD

CLEAR_OUTPUT="$("${BIN}" --db "${DB}" --master-password-env VAULT_MASTER_PASSWORD clear --yes)"
printf '%s\n' "${CLEAR_OUTPUT}" | grep -q '^Cleared 2 entries from the vault$'

EMPTY_AFTER_CLEAR="$("${BIN}" --db "${DB}" --master-password-env VAULT_MASTER_PASSWORD list)"
[ -z "${EMPTY_AFTER_CLEAR}" ]
