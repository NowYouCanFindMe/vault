/**
 * @file vault.h
 * @brief Vault interface and entry type declarations
 * @copyright Copyright (c) 2026 Robert Mwaniki
 */

#pragma once

#include <string>
#include <vector>

struct VaultEntry {
    std::string service;
    std::string username;
    std::string password;
    std::string note;
};

class Vault {
  public:
    /**
     * @brief Opens or creates the vault database at the given path
     * @param[in] db_path Filesystem path to the SQLite database file
     */
    explicit Vault(std::string db_path);
    /**
     * @brief Closes the underlying database connection
     */
    ~Vault();

    /**
     * @brief Checks whether the vault metadata has already been created
     * @return bool True when the vault has been initialized
     */
    bool is_initialized();
    /**
     * @brief Creates the vault metadata and stores the master-password verifier
     * @param[in] master_password Master password used to derive the vault keys
     * @return None
     */
    void initialize(const std::string& master_password);
    /**
     * @brief Adds a new entry and fails if the service already exists
     * @param[in] master_password Master password used to unlock the vault
     * @param[in] entry Vault record to encrypt and store
     * @return None
     */
    void add_entry(const std::string& master_password, const VaultEntry& entry);
    /**
     * @brief Adds or replaces the entry for a service
     * @param[in] master_password Master password used to unlock the vault
     * @param[in] entry Vault record to encrypt and store
     * @return None
     */
    void set_entry(const std::string& master_password, const VaultEntry& entry);
    /**
     * @brief Retrieves and decrypts the entry for a service
     * @param[in] master_password Master password used to unlock the vault
     * @param[in] service Service name to look up
     * @return VaultEntry The decrypted vault record for the service
     */
    VaultEntry get_entry(const std::string& master_password, const std::string& service);
    /**
     * @brief Returns the stored service names in sorted order
     * @param[in] master_password Master password used to unlock the vault
     * @return std::vector<std::string> Sorted list of stored service names
     */
    std::vector<std::string> list_services(const std::string& master_password);
    /**
     * @brief Deletes the entry for a service
     * @param[in] master_password Master password used to unlock the vault
     * @param[in] service Service name to remove
     * @return None
     */
    void remove_entry(const std::string& master_password, const std::string& service);
    /**
     * @brief Deletes all entries from the vault
     * @param[in] master_password Master password used to unlock the vault
     * @return int Number of entries removed
     */
    int clear_entries(const std::string& master_password);

  private:
    struct Keys {
        std::vector<unsigned char> encryption_key;
        std::vector<unsigned char> lookup_key;
        bool bind_entry_to_service_hash = false;

        Keys() = default;
        ~Keys();
        Keys(const Keys&) = delete;
        Keys& operator=(const Keys&) = delete;
        Keys(Keys&&) noexcept = default;
        Keys& operator=(Keys&&) noexcept = default;
    };

    std::string db_path_;
    struct sqlite3* db_;

    /**
     * @brief Creates the database tables required by the vault
     * @return None
     */
    void ensure_tables();
    /**
     * @brief Executes a SQL statement and throws on failure
     * @param[in] sql SQL statement to execute
     * @return None
     */
    void execute(const std::string& sql);
    /**
     * @brief Throws if the vault metadata has not been initialized yet
     * @return None
     */
    void require_initialized();
    /**
     * @brief Verifies the master password and derives the active encryption keys
     * @param[in] master_password Master password used to derive the keys
     * @return Keys Derived keys for encryption and service lookup
     */
    Keys authenticate(const std::string& master_password);
    /**
     * @brief Shared implementation for inserting or replacing an entry
     * @param[in] master_password Master password used to unlock the vault
     * @param[in] entry Vault record to encrypt and store
     * @param[in] replace_existing When true, overwrite an existing entry
     * @return None
     */
    void store_entry(const std::string& master_password, const VaultEntry& entry, bool replace_existing);
};
