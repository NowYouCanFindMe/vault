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

constexpr int kLegacyPbkdf2Iterations = 310000;
constexpr char kSchemaVersion[] = "2";
constexpr char kSchemaVersionKey[] = "schema_version";
constexpr char kKdfAlgorithmKey[] = "kdf_algorithm";
constexpr char kSaltKey[] = "kdf_salt";
constexpr char kIterationsKey[] = "kdf_iterations";
constexpr char kArgon2TimeCostKey[] = "argon2_time_cost";
constexpr char kArgon2MemoryCostKey[] = "argon2_memory_cost_kib";
constexpr char kArgon2ParallelismKey[] = "argon2_parallelism";
constexpr char kVerifierKey[] = "master_verifier";
constexpr char kEntryAadModeKey[] = "entry_aad_mode";
constexpr char kLegacyKdfAlgorithm[] = "pbkdf2-sha256";
constexpr char kArgon2idAlgorithm[] = "argon2id";
constexpr char kServiceHashAadMode[] = "service_hash";
constexpr char kVerifierLabel[] = "vault::verifier:v1";
constexpr char kEncryptionLabel[] = "vault::enc:v1";
constexpr char kLookupLabel[] = "vault::lookup:v1";
constexpr std::uint32_t kArgon2TimeCost = 3;
constexpr std::uint32_t kArgon2MemoryCostKib = 65536;
constexpr std::uint32_t kArgon2Parallelism = 1;

struct VaultMetadata {
    std::string kdfAlgorithm = kLegacyKdfAlgorithm;
    Bytes salt;
    Bytes expectedVerifier;
    int pbkdf2Iterations = kLegacyPbkdf2Iterations;
    std::uint32_t argon2TimeCost = kArgon2TimeCost;
    std::uint32_t argon2MemoryCostKib = kArgon2MemoryCostKib;
    std::uint32_t argon2Parallelism = kArgon2Parallelism;
    bool bindEntryToServiceHash = false;
};

using StatementHandle = std::unique_ptr<sqlite3_stmt, decltype(&sqlite3_finalize)>;

StatementHandle prepare(sqlite3* db, const char* sql) {
    sqlite3_stmt* statement = nullptr;
    if (sqlite3_prepare_v2(db, sql, -1, &statement, nullptr) != SQLITE_OK) {
        throw std::runtime_error(sqlite3_errmsg(db));
    }
    return StatementHandle(statement, sqlite3_finalize);
}

void bind_text(sqlite3_stmt* statement, int index, const std::string& value) {
    if (sqlite3_bind_text(statement, index, value.c_str(), static_cast<int>(value.size()), SQLITE_TRANSIENT) != SQLITE_OK) {
        throw std::runtime_error("failed to bind sqlite text value");
    }
}

void bind_blob(sqlite3_stmt* statement, int index, const Bytes& value) {
    const void* data = value.empty() ? nullptr : value.data();
    if (sqlite3_bind_blob(statement, index, data, static_cast<int>(value.size()), SQLITE_TRANSIENT) != SQLITE_OK) {
        throw std::runtime_error("failed to bind sqlite blob value");
    }
}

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

void write_length_prefixed(Bytes& output, const std::string& value) {
    const std::uint32_t length = static_cast<std::uint32_t>(value.size());
    output.push_back(static_cast<unsigned char>((length >> 24) & 0xff));
    output.push_back(static_cast<unsigned char>((length >> 16) & 0xff));
    output.push_back(static_cast<unsigned char>((length >> 8) & 0xff));
    output.push_back(static_cast<unsigned char>(length & 0xff));
    output.insert(output.end(), value.begin(), value.end());
}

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

Bytes serialize_entry(const VaultEntry& entry) {
    Bytes output;
    output.reserve(entry.service.size() + entry.username.size() + entry.password.size() + entry.note.size() + 16);
    write_length_prefixed(output, entry.service);
    write_length_prefixed(output, entry.username);
    write_length_prefixed(output, entry.password);
    write_length_prefixed(output, entry.note);
    return output;
}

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

Vault::Vault(std::string dbPath) : dbPath_(std::move(dbPath)), db_(nullptr) {
    if (sqlite3_open(dbPath_.c_str(), &db_) != SQLITE_OK) {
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

    if (dbPath_ != ":memory:" && chmod(dbPath_.c_str(), S_IRUSR | S_IWUSR) != 0) {
        throw std::runtime_error("failed to restrict database permissions to the current user");
    }
}

Vault::~Vault() {
    if (db_ != nullptr) {
        sqlite3_close(db_);
    }
}

Vault::Keys::~Keys() {
    wipe(encryptionKey);
    wipe(lookupKey);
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
    return read_single_text(db_, "SELECT value FROM metadata WHERE key = ?", kSchemaVersionKey).has_value();
}

void Vault::require_initialized() {
    if (!is_initialized()) {
        throw std::runtime_error("vault database is not initialized; run `vault init` first");
    }
}

void Vault::initialize(const std::string& masterPassword) {
    if (is_initialized()) {
        throw std::runtime_error("vault database is already initialized");
    }

    const Bytes salt = random_bytes(16);
    Bytes masterKey = derive_key_argon2id(masterPassword, salt, kArgon2TimeCost, kArgon2MemoryCostKib, kArgon2Parallelism, 32);
    SecretGuard<Bytes, wipe> masterKeyGuard(masterKey);
    const Bytes verifier = hmac_sha256(masterKey, kVerifierLabel);

    execute("BEGIN IMMEDIATE TRANSACTION");

    try {
        auto statement = prepare(db_, "INSERT INTO metadata(key, value) VALUES (?, ?)");
        for (const auto& pair : std::vector<std::pair<std::string, std::string>>{
                 {kSchemaVersionKey, kSchemaVersion},
                 {kKdfAlgorithmKey, kArgon2idAlgorithm},
                 {kSaltKey, to_hex(salt)},
                 {kArgon2TimeCostKey, std::to_string(kArgon2TimeCost)},
                 {kArgon2MemoryCostKey, std::to_string(kArgon2MemoryCostKib)},
                 {kArgon2ParallelismKey, std::to_string(kArgon2Parallelism)},
                 {kVerifierKey, to_hex(verifier)},
                 {kEntryAadModeKey, kServiceHashAadMode},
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

Vault::Keys Vault::authenticate(const std::string& masterPassword) {
    require_initialized();

    const auto kdfAlgorithm = read_single_text(db_, "SELECT value FROM metadata WHERE key = ?", kKdfAlgorithmKey);
    const auto saltHex = read_single_text(db_, "SELECT value FROM metadata WHERE key = ?", kSaltKey);
    const auto verifierHex = read_single_text(db_, "SELECT value FROM metadata WHERE key = ?", kVerifierKey);
    const auto entryAadMode = read_single_text(db_, "SELECT value FROM metadata WHERE key = ?", kEntryAadModeKey);

    if (!saltHex || !verifierHex) {
        throw std::runtime_error("vault metadata is incomplete");
    }

    VaultMetadata metadata;
    metadata.kdfAlgorithm = kdfAlgorithm.value_or(kLegacyKdfAlgorithm);
    metadata.salt = from_hex(*saltHex);
    metadata.expectedVerifier = from_hex(*verifierHex);

    if (entryAadMode.has_value()) {
        if (*entryAadMode != kServiceHashAadMode) {
            throw std::runtime_error("vault metadata contains an unsupported entry AAD mode");
        }
        metadata.bindEntryToServiceHash = true;
    }

    if (metadata.kdfAlgorithm == kArgon2idAlgorithm) {
        const auto argon2TimeCost = read_single_text(db_, "SELECT value FROM metadata WHERE key = ?", kArgon2TimeCostKey);
        const auto argon2MemoryCost = read_single_text(db_, "SELECT value FROM metadata WHERE key = ?", kArgon2MemoryCostKey);
        const auto argon2Parallelism = read_single_text(db_, "SELECT value FROM metadata WHERE key = ?", kArgon2ParallelismKey);

        if (!argon2TimeCost || !argon2MemoryCost || !argon2Parallelism) {
            throw std::runtime_error("vault metadata is incomplete");
        }

        metadata.argon2TimeCost = static_cast<std::uint32_t>(std::stoul(*argon2TimeCost));
        metadata.argon2MemoryCostKib = static_cast<std::uint32_t>(std::stoul(*argon2MemoryCost));
        metadata.argon2Parallelism = static_cast<std::uint32_t>(std::stoul(*argon2Parallelism));
    } else if (metadata.kdfAlgorithm == kLegacyKdfAlgorithm) {
        const auto iterationsText = read_single_text(db_, "SELECT value FROM metadata WHERE key = ?", kIterationsKey);
        if (!iterationsText) {
            throw std::runtime_error("vault metadata is incomplete");
        }
        metadata.pbkdf2Iterations = std::stoi(*iterationsText);
    } else {
        throw std::runtime_error("vault metadata contains an unsupported key derivation algorithm");
    }

    Bytes masterKey =
        metadata.kdfAlgorithm == kArgon2idAlgorithm
            ? derive_key_argon2id(
                  masterPassword,
                  metadata.salt,
                  metadata.argon2TimeCost,
                  metadata.argon2MemoryCostKib,
                  metadata.argon2Parallelism,
                  32)
            : derive_key_pbkdf2_sha256(masterPassword, metadata.salt, metadata.pbkdf2Iterations, 32);
    SecretGuard<Bytes, wipe> masterKeyGuard(masterKey);
    const Bytes actualVerifier = hmac_sha256(masterKey, kVerifierLabel);

    if (!constant_time_equals(metadata.expectedVerifier, actualVerifier)) {
        throw std::runtime_error("master password is incorrect");
    }

    Keys keys;
    keys.encryptionKey = hmac_sha256(masterKey, kEncryptionLabel);
    keys.lookupKey = hmac_sha256(masterKey, kLookupLabel);
    keys.bindEntryToServiceHash = metadata.bindEntryToServiceHash;
    return keys;
}

void Vault::store_entry(const std::string& masterPassword, const VaultEntry& entry, bool replaceExisting) {
    if (entry.service.empty()) {
        throw std::runtime_error("service name cannot be empty");
    }
    if (entry.username.empty()) {
        throw std::runtime_error("username cannot be empty");
    }
    if (entry.password.empty()) {
        throw std::runtime_error("password cannot be empty");
    }

    Keys keys = authenticate(masterPassword);
    const Bytes serviceHash = hmac_sha256(keys.lookupKey, entry.service);
    Bytes serialized = serialize_entry(entry);
    SecretGuard<Bytes, wipe> serializedGuard(serialized);
    const Bytes associatedData = keys.bindEntryToServiceHash ? serviceHash : Bytes {};
    EncryptedBlob blob = encrypt_aes_256_gcm(keys.encryptionKey, serialized, associatedData);

    const char* sql =
        replaceExisting
            ? "INSERT INTO entries(service_hash, nonce, ciphertext, tag, created_at, updated_at) "
              "VALUES (?, ?, ?, ?, CURRENT_TIMESTAMP, CURRENT_TIMESTAMP) "
              "ON CONFLICT(service_hash) DO UPDATE SET "
              "nonce = excluded.nonce, ciphertext = excluded.ciphertext, tag = excluded.tag, updated_at = CURRENT_TIMESTAMP"
            : "INSERT INTO entries(service_hash, nonce, ciphertext, tag) VALUES (?, ?, ?, ?)";

    auto statement = prepare(db_, sql);
    bind_blob(statement.get(), 1, serviceHash);
    bind_blob(statement.get(), 2, blob.nonce);
    bind_blob(statement.get(), 3, blob.ciphertext);
    bind_blob(statement.get(), 4, blob.tag);

    if (sqlite3_step(statement.get()) != SQLITE_DONE) {
        if (!replaceExisting && sqlite3_extended_errcode(db_) == SQLITE_CONSTRAINT_PRIMARYKEY) {
            throw std::runtime_error("an entry for that service already exists; use `vault set` to replace it");
        }
        throw std::runtime_error(sqlite3_errmsg(db_));
    }
}

void Vault::add_entry(const std::string& masterPassword, const VaultEntry& entry) {
    store_entry(masterPassword, entry, false);
}

void Vault::set_entry(const std::string& masterPassword, const VaultEntry& entry) {
    store_entry(masterPassword, entry, true);
}

VaultEntry Vault::get_entry(const std::string& masterPassword, const std::string& service) {
    Keys keys = authenticate(masterPassword);
    const Bytes serviceHash = hmac_sha256(keys.lookupKey, service);
    const Bytes associatedData = keys.bindEntryToServiceHash ? serviceHash : Bytes {};

    auto statement = prepare(db_, "SELECT nonce, ciphertext, tag FROM entries WHERE service_hash = ?");
    bind_blob(statement.get(), 1, serviceHash);

    if (sqlite3_step(statement.get()) != SQLITE_ROW) {
        throw std::runtime_error("service was not found in the vault");
    }

    EncryptedBlob blob;
    const auto* nonce = static_cast<const unsigned char*>(sqlite3_column_blob(statement.get(), 0));
    const auto* ciphertext = static_cast<const unsigned char*>(sqlite3_column_blob(statement.get(), 1));
    const auto* tag = static_cast<const unsigned char*>(sqlite3_column_blob(statement.get(), 2));
    const int nonceSize = sqlite3_column_bytes(statement.get(), 0);
    const int ciphertextSize = sqlite3_column_bytes(statement.get(), 1);
    const int tagSize = sqlite3_column_bytes(statement.get(), 2);

    blob.nonce.assign(nonce, nonce + nonceSize);
    blob.ciphertext.assign(ciphertext, ciphertext + ciphertextSize);
    blob.tag.assign(tag, tag + tagSize);

    Bytes plaintext = decrypt_aes_256_gcm(keys.encryptionKey, blob, associatedData);
    SecretGuard<Bytes, wipe> plaintextGuard(plaintext);
    return deserialize_entry(plaintext);
}

std::vector<std::string> Vault::list_services(const std::string& masterPassword) {
    Keys keys = authenticate(masterPassword);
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

        Bytes serviceHash;
        EncryptedBlob blob;
        const auto* serviceHashBlob = static_cast<const unsigned char*>(sqlite3_column_blob(statement.get(), 0));
        const auto* nonce = static_cast<const unsigned char*>(sqlite3_column_blob(statement.get(), 1));
        const auto* ciphertext = static_cast<const unsigned char*>(sqlite3_column_blob(statement.get(), 2));
        const auto* tag = static_cast<const unsigned char*>(sqlite3_column_blob(statement.get(), 3));
        const int serviceHashSize = sqlite3_column_bytes(statement.get(), 0);
        const int nonceSize = sqlite3_column_bytes(statement.get(), 1);
        const int ciphertextSize = sqlite3_column_bytes(statement.get(), 2);
        const int tagSize = sqlite3_column_bytes(statement.get(), 3);

        serviceHash.assign(serviceHashBlob, serviceHashBlob + serviceHashSize);
        blob.nonce.assign(nonce, nonce + nonceSize);
        blob.ciphertext.assign(ciphertext, ciphertext + ciphertextSize);
        blob.tag.assign(tag, tag + tagSize);

        const Bytes associatedData = keys.bindEntryToServiceHash ? serviceHash : Bytes {};
        Bytes plaintext = decrypt_aes_256_gcm(keys.encryptionKey, blob, associatedData);
        SecretGuard<Bytes, wipe> plaintextGuard(plaintext);
        services.push_back(deserialize_entry(plaintext).service);
    }

    std::sort(services.begin(), services.end());
    return services;
}

void Vault::remove_entry(const std::string& masterPassword, const std::string& service) {
    Keys keys = authenticate(masterPassword);
    const Bytes serviceHash = hmac_sha256(keys.lookupKey, service);

    auto statement = prepare(db_, "DELETE FROM entries WHERE service_hash = ?");
    bind_blob(statement.get(), 1, serviceHash);

    if (sqlite3_step(statement.get()) != SQLITE_DONE) {
        throw std::runtime_error(sqlite3_errmsg(db_));
    }

    if (sqlite3_changes(db_) == 0) {
        throw std::runtime_error("service was not found in the vault");
    }
}

int Vault::clear_entries(const std::string& masterPassword) {
    authenticate(masterPassword);

    auto statement = prepare(db_, "DELETE FROM entries");
    if (sqlite3_step(statement.get()) != SQLITE_DONE) {
        throw std::runtime_error(sqlite3_errmsg(db_));
    }

    return sqlite3_changes(db_);
}
