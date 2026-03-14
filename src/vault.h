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
    explicit Vault(std::string dbPath);
    ~Vault();

    bool is_initialized();
    void initialize(const std::string& masterPassword);
    void add_entry(const std::string& masterPassword, const VaultEntry& entry);
    void set_entry(const std::string& masterPassword, const VaultEntry& entry);
    VaultEntry get_entry(const std::string& masterPassword, const std::string& service);
    std::vector<std::string> list_services(const std::string& masterPassword);
    void remove_entry(const std::string& masterPassword, const std::string& service);
    int clear_entries(const std::string& masterPassword);

  private:
    struct Keys {
        std::vector<unsigned char> encryptionKey;
        std::vector<unsigned char> lookupKey;
        bool bindEntryToServiceHash = false;

        Keys() = default;
        ~Keys();
        Keys(const Keys&) = delete;
        Keys& operator=(const Keys&) = delete;
        Keys(Keys&&) noexcept = default;
        Keys& operator=(Keys&&) noexcept = default;
    };

    std::string dbPath_;
    struct sqlite3* db_;

    void ensure_tables();
    void execute(const std::string& sql);
    void require_initialized();
    Keys authenticate(const std::string& masterPassword);
    void store_entry(const std::string& masterPassword, const VaultEntry& entry, bool replaceExisting);
};
