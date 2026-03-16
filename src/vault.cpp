/**
 * @file vault.cpp
 * @brief Vault storage implementation and database operations
 * @copyright Copyright (c) 2026 Robert Mwaniki
 */

#include "vault.h"

#include "crypto.h"
#include "secret_guard.h"

#include <algorithm>
#include <cstdint>
#include <memory>
#include <optional>
#include <stdexcept>
#include <utility>

#include <sqlite3.h>
#include <sys/stat.h>

namespace {

constexpr int k_legacy_pbkdf2_iterations = 310000;
constexpr char k_schema_version[] = "2";
constexpr char k_schema_version_key[] = "schema_version";
constexpr char k_kdf_algorithm_key[] = "kdf_algorithm";
constexpr char k_salt_key[] = "kdf_salt";
constexpr char k_iterations_key[] = "kdf_iterations";
constexpr char k_argon2_time_cost_key[] = "argon2_time_cost";
constexpr char k_argon2_memory_cost_key[] = "argon2_memory_cost_kib";
constexpr char k_argon2_parallelism_key[] = "argon2_parallelism";
constexpr char k_verifier_key[] = "master_verifier";
constexpr char k_entry_aad_mode_key[] = "entry_aad_mode";
constexpr char k_legacy_kdf_algorithm[] = "pbkdf2-sha256";
constexpr char k_argon2id_algorithm[] = "argon2id";
constexpr char k_service_hash_aad_mode[] = "service_hash";
constexpr char k_verifier_label[] = "vault::verifier:v1";
constexpr char k_encryption_label[] = "vault::enc:v1";
constexpr char k_lookup_label[] = "vault::lookup:v1";
constexpr std::uint32_t k_argon2_time_cost = 3;
constexpr std::uint32_t k_argon2_memory_cost_kib = 65536;
constexpr std::uint32_t k_argon2_parallelism = 1;

struct VaultMetadata {
    std::string kdf_algorithm = k_legacy_kdf_algorithm;
    Bytes salt;
    Bytes expected_verifier;
    int pbkdf2_iterations = k_legacy_pbkdf2_iterations;
    std::uint32_t argon2_time_cost = k_argon2_time_cost;
    std::uint32_t argon2_memory_cost_kib = k_argon2_memory_cost_kib;
    std::uint32_t argon2_parallelism = k_argon2_parallelism;
    bool bind_entry_to_service_hash = false;
};

using StatementHandle = std::unique_ptr<sqlite3_stmt, decltype(&sqlite3_finalize)>;

/**
 * @brief Prepares a SQLite statement and throws if compilation fails
 * @param[in] db SQLite database connection
 * @param[in] sql SQL statement to compile
 * @return StatementHandle Finalized statement handle ready for binding
 */
StatementHandle prepare(sqlite3* db, const char* sql) {
    sqlite3_stmt* statement = nullptr;
    if (sqlite3_prepare_v2(db, sql, -1, &statement, nullptr) != SQLITE_OK) {
        throw std::runtime_error(sqlite3_errmsg(db));
    }
    return StatementHandle(statement, sqlite3_finalize);
}

/**
 * @brief Binds a string parameter to a prepared SQLite statement
 * @param[in,out] statement Prepared SQLite statement to update
 * @param[in] index One-based SQLite parameter index
 * @param[in] value Text value to bind
 * @return None
 */
void bind_text(sqlite3_stmt* statement, int index, const std::string& value) {
    if (sqlite3_bind_text(statement, index, value.c_str(), static_cast<int>(value.size()), SQLITE_TRANSIENT) != SQLITE_OK) {
        throw std::runtime_error("failed to bind sqlite text value");
    }
}

/**
 * @brief Binds a byte buffer parameter to a prepared SQLite statement
 * @param[in,out] statement Prepared SQLite statement to update
 * @param[in] index One-based SQLite parameter index
 * @param[in] value Binary value to bind
 * @return None
 */
void bind_blob(sqlite3_stmt* statement, int index, const Bytes& value) {
    const void* data = value.empty() ? nullptr : value.data();
    if (sqlite3_bind_blob(statement, index, data, static_cast<int>(value.size()), SQLITE_TRANSIENT) != SQLITE_OK) {
        throw std::runtime_error("failed to bind sqlite blob value");
    }
}

/**
 * @brief Reads the first text column from a keyed metadata query
 * @param[in] db SQLite database connection
 * @param[in] sql SQL statement that expects a single key parameter
 * @param[in] key Metadata key to bind to the query
 * @return std::optional<std::string> Queried value, or std::nullopt when absent
 */
std::optional<std::string> read_single_text(sqlite3* db, const char* sql, const std::string& key) {
    auto statement = prepare(db, sql);
    bind_text(statement.get(), 1, key);

    const int step = sqlite3_step(statement.get());
    if (step == SQLITE_ROW) {
        const unsigned char* text = sqlite3_column_text(statement.get(), 0);
        return text == nullptr ? std::optional<std::string>("") : std::optional<std::string>(reinterpret_cast<const char*>(text));
    }
    if (step == SQLITE_DONE) {
        return std::nullopt;
    }

    throw std::runtime_error(sqlite3_errmsg(db));
}

/**
 * @brief Encodes a string with a fixed-width length prefix
 * @param[in,out] output Destination byte buffer to append to
 * @param[in] value String value to encode
 * @return None
 */
void write_length_prefixed(Bytes& output, const std::string& value) {
    const std::uint32_t length = static_cast<std::uint32_t>(value.size());
    output.push_back(static_cast<unsigned char>((length >> 24) & 0xff));
    output.push_back(static_cast<unsigned char>((length >> 16) & 0xff));
    output.push_back(static_cast<unsigned char>((length >> 8) & 0xff));
    output.push_back(static_cast<unsigned char>(length & 0xff));
    output.insert(output.end(), value.begin(), value.end());
}

/**
 * @brief Decodes a string written by write_length_prefixed
 * @param[in] input Serialized byte buffer to read from
 * @param[in,out] offset Current byte offset, advanced past the decoded string
 * @return std::string Decoded string value
 */
std::string read_length_prefixed(const Bytes& input, std::size_t& offset) {
    if (offset + 4 > input.size()) {
        throw std::runtime_error("vault entry is corrupt");
    }

    const std::uint32_t length =
        (static_cast<std::uint32_t>(input[offset]) << 24) |
        (static_cast<std::uint32_t>(input[offset + 1]) << 16) |
        (static_cast<std::uint32_t>(input[offset + 2]) << 8) |
        static_cast<std::uint32_t>(input[offset + 3]);

    offset += 4;
    if (offset + length > input.size()) {
        throw std::runtime_error("vault entry is corrupt");
    }

    std::string value(reinterpret_cast<const char*>(input.data() + offset), length);
    offset += length;
    return value;
}

/**
 * @brief Serializes a vault entry into a compact binary payload
 * @param[in] entry Vault entry to encode
 * @return Bytes Serialized binary representation of the entry
 */
Bytes serialize_entry(const VaultEntry& entry) {
    Bytes output;
    output.reserve(entry.service.size() + entry.username.size() + entry.password.size() + entry.note.size() + 16);
    write_length_prefixed(output, entry.service);
    write_length_prefixed(output, entry.username);
    write_length_prefixed(output, entry.password);
    write_length_prefixed(output, entry.note);
    return output;
}

/**
 * @brief Deserializes a stored binary payload back into a vault entry
 * @param[in] input Serialized entry payload
 * @return VaultEntry Decoded vault entry
 */
VaultEntry deserialize_entry(const Bytes& input) {
    std::size_t offset = 0;
    VaultEntry entry;
    entry.service = read_length_prefixed(input, offset);
    entry.username = read_length_prefixed(input, offset);
    entry.password = read_length_prefixed(input, offset);
    entry.note = read_length_prefixed(input, offset);

    if (offset != input.size()) {
        throw std::runtime_error("vault entry is corrupt");
    }

    return entry;
}

}  // namespace

Vault::Vault(std::string db_path) : db_path_(std::move(db_path)), db_(nullptr) {
    if (sqlite3_open(db_path_.c_str(), &db_) != SQLITE_OK) {
        const std::string message = db_ == nullptr ? "failed to open sqlite database" : sqlite3_errmsg(db_);
        if (db_ != nullptr) {
            sqlite3_close(db_);
            db_ = nullptr;
        }
        throw std::runtime_error(message);
    }

    sqlite3_extended_result_codes(db_, 1);
    execute("PRAGMA secure_delete = ON");
    ensure_tables();

    if (db_path_ != ":memory:" && chmod(db_path_.c_str(), S_IRUSR | S_IWUSR) != 0) {
        throw std::runtime_error("failed to restrict database permissions to the current user");
    }
}

Vault::~Vault() {
    if (db_ != nullptr) {
        sqlite3_close(db_);
    }
}

Vault::Keys::~Keys() {
    wipe(encryption_key);
    wipe(lookup_key);
}

void Vault::ensure_tables() {
    execute("CREATE TABLE IF NOT EXISTS metadata (key TEXT PRIMARY KEY, value TEXT NOT NULL)");
    execute(
        "CREATE TABLE IF NOT EXISTS entries ("
        "service_hash BLOB PRIMARY KEY,"
        "nonce BLOB NOT NULL,"
        "ciphertext BLOB NOT NULL,"
        "tag BLOB NOT NULL,"
        "created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,"
        "updated_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP"
        ")");
}

void Vault::execute(const std::string& sql) {
    char* error = nullptr;
    const int rc = sqlite3_exec(db_, sql.c_str(), nullptr, nullptr, &error);
    if (rc != SQLITE_OK) {
        const std::string message = error == nullptr ? sqlite3_errmsg(db_) : error;
        if (error != nullptr) {
            sqlite3_free(error);
        }
        throw std::runtime_error(message);
    }
}

bool Vault::is_initialized() {
    return read_single_text(db_, "SELECT value FROM metadata WHERE key = ?", k_schema_version_key).has_value();
}

void Vault::require_initialized() {
    if (!is_initialized()) {
        throw std::runtime_error("vault database is not initialized; run `vault init` first");
    }
}

void Vault::initialize(const std::string& master_password) {
    if (is_initialized()) {
        throw std::runtime_error("vault database is already initialized");
    }

    const Bytes salt = random_bytes(16);
    Bytes master_key = derive_key_argon2id(master_password, salt, k_argon2_time_cost, k_argon2_memory_cost_kib, k_argon2_parallelism, 32);
    SecretGuard<Bytes, wipe> master_key_guard(master_key);
    const Bytes verifier = hmac_sha256(master_key, k_verifier_label);

    execute("BEGIN IMMEDIATE TRANSACTION");

    try {
        auto statement = prepare(db_, "INSERT INTO metadata(key, value) VALUES (?, ?)");
        for (const auto& pair : std::vector<std::pair<std::string, std::string>>{
                 {k_schema_version_key, k_schema_version},
                 {k_kdf_algorithm_key, k_argon2id_algorithm},
                 {k_salt_key, to_hex(salt)},
                 {k_argon2_time_cost_key, std::to_string(k_argon2_time_cost)},
                 {k_argon2_memory_cost_key, std::to_string(k_argon2_memory_cost_kib)},
                 {k_argon2_parallelism_key, std::to_string(k_argon2_parallelism)},
                 {k_verifier_key, to_hex(verifier)},
                 {k_entry_aad_mode_key, k_service_hash_aad_mode},
             }) {
            sqlite3_reset(statement.get());
            sqlite3_clear_bindings(statement.get());
            bind_text(statement.get(), 1, pair.first);
            bind_text(statement.get(), 2, pair.second);
            if (sqlite3_step(statement.get()) != SQLITE_DONE) {
                throw std::runtime_error(sqlite3_errmsg(db_));
            }
        }

        execute("COMMIT");
    } catch (...) {
        execute("ROLLBACK");
        throw;
    }
}

Vault::Keys Vault::authenticate(const std::string& master_password) {
    require_initialized();

    const auto kdf_algorithm = read_single_text(db_, "SELECT value FROM metadata WHERE key = ?", k_kdf_algorithm_key);
    const auto salt_hex = read_single_text(db_, "SELECT value FROM metadata WHERE key = ?", k_salt_key);
    const auto verifier_hex = read_single_text(db_, "SELECT value FROM metadata WHERE key = ?", k_verifier_key);
    const auto entry_aad_mode = read_single_text(db_, "SELECT value FROM metadata WHERE key = ?", k_entry_aad_mode_key);

    if (!salt_hex || !verifier_hex) {
        throw std::runtime_error("vault metadata is incomplete");
    }

    VaultMetadata metadata;
    metadata.kdf_algorithm = kdf_algorithm.value_or(k_legacy_kdf_algorithm);
    metadata.salt = from_hex(*salt_hex);
    metadata.expected_verifier = from_hex(*verifier_hex);

    if (entry_aad_mode.has_value()) {
        if (*entry_aad_mode != k_service_hash_aad_mode) {
            throw std::runtime_error("vault metadata contains an unsupported entry AAD mode");
        }
        metadata.bind_entry_to_service_hash = true;
    }

    if (metadata.kdf_algorithm == k_argon2id_algorithm) {
        const auto argon2_time_cost = read_single_text(db_, "SELECT value FROM metadata WHERE key = ?", k_argon2_time_cost_key);
        const auto argon2_memory_cost = read_single_text(db_, "SELECT value FROM metadata WHERE key = ?", k_argon2_memory_cost_key);
        const auto argon2_parallelism = read_single_text(db_, "SELECT value FROM metadata WHERE key = ?", k_argon2_parallelism_key);

        if (!argon2_time_cost || !argon2_memory_cost || !argon2_parallelism) {
            throw std::runtime_error("vault metadata is incomplete");
        }

        metadata.argon2_time_cost = static_cast<std::uint32_t>(std::stoul(*argon2_time_cost));
        metadata.argon2_memory_cost_kib = static_cast<std::uint32_t>(std::stoul(*argon2_memory_cost));
        metadata.argon2_parallelism = static_cast<std::uint32_t>(std::stoul(*argon2_parallelism));
    } else if (metadata.kdf_algorithm == k_legacy_kdf_algorithm) {
        const auto iterations_text = read_single_text(db_, "SELECT value FROM metadata WHERE key = ?", k_iterations_key);
        if (!iterations_text) {
            throw std::runtime_error("vault metadata is incomplete");
        }
        metadata.pbkdf2_iterations = std::stoi(*iterations_text);
    } else {
        throw std::runtime_error("vault metadata contains an unsupported key derivation algorithm");
    }

    Bytes master_key =
        metadata.kdf_algorithm == k_argon2id_algorithm
            ? derive_key_argon2id(
                  master_password,
                  metadata.salt,
                  metadata.argon2_time_cost,
                  metadata.argon2_memory_cost_kib,
                  metadata.argon2_parallelism,
                  32)
            : derive_key_pbkdf2_sha256(master_password, metadata.salt, metadata.pbkdf2_iterations, 32);
    SecretGuard<Bytes, wipe> master_key_guard(master_key);
    const Bytes actual_verifier = hmac_sha256(master_key, k_verifier_label);

    if (!constant_time_equals(metadata.expected_verifier, actual_verifier)) {
        throw std::runtime_error("master password is incorrect");
    }

    Keys keys;
    keys.encryption_key = hmac_sha256(master_key, k_encryption_label);
    keys.lookup_key = hmac_sha256(master_key, k_lookup_label);
    keys.bind_entry_to_service_hash = metadata.bind_entry_to_service_hash;
    return keys;
}

void Vault::store_entry(const std::string& master_password, const VaultEntry& entry, bool replace_existing) {
    if (entry.service.empty()) {
        throw std::runtime_error("service name cannot be empty");
    }
    if (entry.username.empty()) {
        throw std::runtime_error("username cannot be empty");
    }
    if (entry.password.empty()) {
        throw std::runtime_error("password cannot be empty");
    }

    Keys keys = authenticate(master_password);
    const Bytes service_hash = hmac_sha256(keys.lookup_key, entry.service);
    Bytes serialized = serialize_entry(entry);
    SecretGuard<Bytes, wipe> serialized_guard(serialized);
    const Bytes associated_data = keys.bind_entry_to_service_hash ? service_hash : Bytes {};
    EncryptedBlob blob = encrypt_aes_256_gcm(keys.encryption_key, serialized, associated_data);

    const char* sql =
        replace_existing
            ? "INSERT INTO entries(service_hash, nonce, ciphertext, tag, created_at, updated_at) "
              "VALUES (?, ?, ?, ?, CURRENT_TIMESTAMP, CURRENT_TIMESTAMP) "
              "ON CONFLICT(service_hash) DO UPDATE SET "
              "nonce = excluded.nonce, ciphertext = excluded.ciphertext, tag = excluded.tag, updated_at = CURRENT_TIMESTAMP"
            : "INSERT INTO entries(service_hash, nonce, ciphertext, tag) VALUES (?, ?, ?, ?)";

    auto statement = prepare(db_, sql);
    bind_blob(statement.get(), 1, service_hash);
    bind_blob(statement.get(), 2, blob.nonce);
    bind_blob(statement.get(), 3, blob.ciphertext);
    bind_blob(statement.get(), 4, blob.tag);

    if (sqlite3_step(statement.get()) != SQLITE_DONE) {
        if (!replace_existing && sqlite3_extended_errcode(db_) == SQLITE_CONSTRAINT_PRIMARYKEY) {
            throw std::runtime_error("an entry for that service already exists; use `vault set` to replace it");
        }
        throw std::runtime_error(sqlite3_errmsg(db_));
    }
}

void Vault::add_entry(const std::string& master_password, const VaultEntry& entry) {
    store_entry(master_password, entry, false);
}

void Vault::set_entry(const std::string& master_password, const VaultEntry& entry) {
    store_entry(master_password, entry, true);
}

VaultEntry Vault::get_entry(const std::string& master_password, const std::string& service) {
    Keys keys = authenticate(master_password);
    const Bytes service_hash = hmac_sha256(keys.lookup_key, service);
    const Bytes associated_data = keys.bind_entry_to_service_hash ? service_hash : Bytes {};

    auto statement = prepare(db_, "SELECT nonce, ciphertext, tag FROM entries WHERE service_hash = ?");
    bind_blob(statement.get(), 1, service_hash);

    if (sqlite3_step(statement.get()) != SQLITE_ROW) {
        throw std::runtime_error("service was not found in the vault");
    }

    EncryptedBlob blob;
    const auto* nonce = static_cast<const unsigned char*>(sqlite3_column_blob(statement.get(), 0));
    const auto* ciphertext = static_cast<const unsigned char*>(sqlite3_column_blob(statement.get(), 1));
    const auto* tag = static_cast<const unsigned char*>(sqlite3_column_blob(statement.get(), 2));
    const int nonce_size = sqlite3_column_bytes(statement.get(), 0);
    const int ciphertext_size = sqlite3_column_bytes(statement.get(), 1);
    const int tag_size = sqlite3_column_bytes(statement.get(), 2);

    blob.nonce.assign(nonce, nonce + nonce_size);
    blob.ciphertext.assign(ciphertext, ciphertext + ciphertext_size);
    blob.tag.assign(tag, tag + tag_size);

    Bytes plaintext = decrypt_aes_256_gcm(keys.encryption_key, blob, associated_data);
    SecretGuard<Bytes, wipe> plaintext_guard(plaintext);
    return deserialize_entry(plaintext);
}

std::vector<std::string> Vault::list_services(const std::string& master_password) {
    Keys keys = authenticate(master_password);
    auto statement = prepare(db_, "SELECT service_hash, nonce, ciphertext, tag FROM entries");

    std::vector<std::string> services;

    while (true) {
        const int step = sqlite3_step(statement.get());
        if (step == SQLITE_DONE) {
            break;
        }
        if (step != SQLITE_ROW) {
            throw std::runtime_error(sqlite3_errmsg(db_));
        }

        Bytes service_hash;
        EncryptedBlob blob;
        const auto* service_hash_blob = static_cast<const unsigned char*>(sqlite3_column_blob(statement.get(), 0));
        const auto* nonce = static_cast<const unsigned char*>(sqlite3_column_blob(statement.get(), 1));
        const auto* ciphertext = static_cast<const unsigned char*>(sqlite3_column_blob(statement.get(), 2));
        const auto* tag = static_cast<const unsigned char*>(sqlite3_column_blob(statement.get(), 3));
        const int service_hash_size = sqlite3_column_bytes(statement.get(), 0);
        const int nonce_size = sqlite3_column_bytes(statement.get(), 1);
        const int ciphertext_size = sqlite3_column_bytes(statement.get(), 2);
        const int tag_size = sqlite3_column_bytes(statement.get(), 3);

        service_hash.assign(service_hash_blob, service_hash_blob + service_hash_size);
        blob.nonce.assign(nonce, nonce + nonce_size);
        blob.ciphertext.assign(ciphertext, ciphertext + ciphertext_size);
        blob.tag.assign(tag, tag + tag_size);

        const Bytes associated_data = keys.bind_entry_to_service_hash ? service_hash : Bytes {};
        Bytes plaintext = decrypt_aes_256_gcm(keys.encryption_key, blob, associated_data);
        SecretGuard<Bytes, wipe> plaintext_guard(plaintext);
        services.push_back(deserialize_entry(plaintext).service);
    }

    std::sort(services.begin(), services.end());
    return services;
}

void Vault::remove_entry(const std::string& master_password, const std::string& service) {
    Keys keys = authenticate(master_password);
    const Bytes service_hash = hmac_sha256(keys.lookup_key, service);

    auto statement = prepare(db_, "DELETE FROM entries WHERE service_hash = ?");
    bind_blob(statement.get(), 1, service_hash);

    if (sqlite3_step(statement.get()) != SQLITE_DONE) {
        throw std::runtime_error(sqlite3_errmsg(db_));
    }

    if (sqlite3_changes(db_) == 0) {
        throw std::runtime_error("service was not found in the vault");
    }
}

int Vault::clear_entries(const std::string& master_password) {
    authenticate(master_password);

    auto statement = prepare(db_, "DELETE FROM entries");
    if (sqlite3_step(statement.get()) != SQLITE_DONE) {
        throw std::runtime_error(sqlite3_errmsg(db_));
    }

    return sqlite3_changes(db_);
}
