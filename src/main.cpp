/**
 * @file main.cpp
 * @brief Command-line entry point and command dispatch for the vault application
 * @copyright Copyright (c) 2026 Robert Mwaniki
 */

#include "terminal.h"
#include "vault.h"
#include "secret_guard.h"

#include <cstdlib>
#include <exception>
#include <iostream>
#include <optional>
#include <stdexcept>
#include <string>
namespace {

struct GlobalOptions {
    std::string db_path = "vault.db";
    std::optional<std::string> master_password_env;
};

enum class Command {
    init,
    add,
    set,
    get,
    list,
    remove,
    clear,
};

/**
 * @brief Reads a required value from the process environment
 * @param[in] variable_name Environment variable name to resolve
 * @return std::string Environment variable value
 */
std::string require_environment_value(const std::string& variable_name) {
    const char* value = std::getenv(variable_name.c_str());
    if (value == nullptr) {
        throw std::runtime_error("environment variable `" + variable_name + "` is not set");
    }
    return value;
}

/**
 * @brief Reads the master password from an environment variable or the terminal
 * @param[in] options Global CLI options that control password sourcing
 * @param[in] confirm When true, require the password to be entered twice
 * @return std::string Master password value
 */
std::string read_master_password(const GlobalOptions& options, bool confirm) {
    if (options.master_password_env.has_value()) {
        return require_environment_value(*options.master_password_env);
    }

    if (confirm) {
        return read_hidden_with_confirmation("Master password: ", "Confirm master password: ");
    }

    return read_hidden("Master password: ");
}

/**
 * @brief Reads the entry password from an environment variable or the terminal
 * @param[in] env_variable Optional environment variable that stores the entry password
 * @return std::string Entry password value
 */
std::string read_entry_password(const std::optional<std::string>& env_variable) {
    if (env_variable.has_value()) {
        return require_environment_value(*env_variable);
    }

    return read_hidden_with_confirmation("Entry password: ", "Confirm entry password: ");
}

/**
 * @brief Prints the command-line usage summary
 * @return None
 */
void print_usage() {
    std::cout
        << "Usage:\n"
        << "  vault [--db PATH] [--master-password-env VAR] init\n"
        << "  vault [--db PATH] [--master-password-env VAR] add SERVICE [--username NAME|-u NAME] [--note TEXT] [--entry-password-env VAR]\n"
        << "  vault [--db PATH] [--master-password-env VAR] set SERVICE [--username NAME|-u NAME] [--note TEXT] [--entry-password-env VAR]\n"
        << "  vault [--db PATH] [--master-password-env VAR] get SERVICE [--show-password]\n"
        << "  vault [--db PATH] [--master-password-env VAR] list\n"
        << "  vault [--db PATH] [--master-password-env VAR] remove SERVICE\n"
        << "  vault [--db PATH] [--master-password-env VAR] clear [--yes]\n";
}

/**
 * @brief Converts the command name string into a dispatch enum
 * @param[in] command Command name taken from the CLI
 * @return Command Parsed command value
 */
Command parse_command(const std::string& command) {
    if (command == "init") {
        return Command::init;
    }
    if (command == "add") {
        return Command::add;
    }
    if (command == "set") {
        return Command::set;
    }
    if (command == "get") {
        return Command::get;
    }
    if (command == "list") {
        return Command::list;
    }
    if (command == "remove") {
        return Command::remove;
    }
    if (command == "clear") {
        return Command::clear;
    }

    throw std::runtime_error("unknown command `" + command + "`");
}

/**
 * @brief Builds a vault entry from CLI arguments and interactive prompts
 * @param[in] service Service name for the entry
 * @param[in] start_index Index of the first command-specific argument
 * @param[in] argc Number of command-line arguments
 * @param[in] argv Command-line argument array
 * @param[in,out] entry_password_env Optional destination for the entry password environment variable name
 * @return VaultEntry Populated vault entry
 */
VaultEntry read_entry_from_args(
    const std::string& service,
    int start_index,
    int argc,
    char* argv[],
    std::optional<std::string>* entry_password_env) {
    VaultEntry entry;
    entry.service = service;

    for (int i = start_index; i < argc; ++i) {
        const std::string argument = argv[i];

        if (argument == "--username" || argument == "-u") {
            if (i + 1 >= argc) {
                throw std::runtime_error("missing value for --username/-u");
            }
            entry.username = argv[++i];
            continue;
        }
        if (argument == "--note") {
            if (i + 1 >= argc) {
                throw std::runtime_error("missing value for --note");
            }
            entry.note = argv[++i];
            continue;
        }
        if (argument == "--entry-password-env") {
            if (i + 1 >= argc) {
                throw std::runtime_error("missing value for --entry-password-env");
            }
            *entry_password_env = argv[++i];
            continue;
        }

        throw std::runtime_error("unknown option `" + argument + "`");
    }

    if (entry.username.empty()) {
        entry.username = read_line("Username: ");
    }

    entry.password = read_entry_password(*entry_password_env);
    return entry;
}

/**
 * @brief Handles the `init` command
 * @param[in] options Global CLI options
 * @param[in,out] vault Vault instance to initialize
 * @return int Process exit code
 */
int handle_init(const GlobalOptions& options, Vault& vault) {
    std::string master_password = read_master_password(options, true);
    SecretGuard<std::string, wipe_string> master_password_guard(master_password);
    vault.initialize(master_password);
    std::cout << "Vault initialized at " << options.db_path << '\n';
    return 0;
}

/**
 * @brief Handles the `add` and `set` commands
 * @param[in] command Parsed command that selects add or set behavior
 * @param[in] options Global CLI options
 * @param[in,out] vault Vault instance to update
 * @param[in] index Index of the first command-specific argument
 * @param[in] argc Number of command-line arguments
 * @param[in] argv Command-line argument array
 * @return int Process exit code
 */
int handle_add_or_set(
    Command command,
    const GlobalOptions& options,
    Vault& vault,
    int index,
    int argc,
    char* argv[]) {
    if (index >= argc) {
        throw std::runtime_error("missing service name");
    }

    const std::string service = argv[index++];
    std::optional<std::string> entry_password_env;
    VaultEntry entry = read_entry_from_args(service, index, argc, argv, &entry_password_env);
    SecretGuard<std::string, wipe_string> entry_password_guard(entry.password);
    std::string master_password = read_master_password(options, false);
    SecretGuard<std::string, wipe_string> master_password_guard(master_password);

    if (command == Command::add) {
        vault.add_entry(master_password, entry);
        std::cout << "Stored entry for " << entry.service << '\n';
    } else {
        vault.set_entry(master_password, entry);
        std::cout << "Updated entry for " << entry.service << '\n';
    }

    return 0;
}

/**
 * @brief Handles the `get` command
 * @param[in] options Global CLI options
 * @param[in,out] vault Vault instance to query
 * @param[in] index Index of the first command-specific argument
 * @param[in] argc Number of command-line arguments
 * @param[in] argv Command-line argument array
 * @return int Process exit code
 */
int handle_get(const GlobalOptions& options, Vault& vault, int index, int argc, char* argv[]) {
    if (index >= argc) {
        throw std::runtime_error("missing service name");
    }

    const std::string service = argv[index];
    bool show_password = false;
    for (int i = index + 1; i < argc; ++i) {
        const std::string argument = argv[i];
        if (argument == "--show-password") {
            show_password = true;
            continue;
        }
        throw std::runtime_error("unknown option `" + argument + "`");
    }

    std::string master_password = read_master_password(options, false);
    SecretGuard<std::string, wipe_string> master_password_guard(master_password);
    VaultEntry entry = vault.get_entry(master_password, service);
    SecretGuard<std::string, wipe_string> entry_password_guard(entry.password);

    std::cout << "Service: " << entry.service << '\n';
    std::cout << "Username: " << entry.username << '\n';
    if (show_password) {
        std::cout << "Password: " << entry.password << '\n';
    } else {
        std::cout << "Password: [hidden; pass --show-password to reveal]" << '\n';
    }
    if (!entry.note.empty()) {
        std::cout << "Note: " << entry.note << '\n';
    }

    return 0;
}

/**
 * @brief Handles the `list` command
 * @param[in] options Global CLI options
 * @param[in,out] vault Vault instance to query
 * @return int Process exit code
 */
int handle_list(const GlobalOptions& options, Vault& vault) {
    std::string master_password = read_master_password(options, false);
    SecretGuard<std::string, wipe_string> master_password_guard(master_password);
    const auto services = vault.list_services(master_password);

    for (const auto& service : services) {
        std::cout << service << '\n';
    }

    return 0;
}

/**
 * @brief Handles the `remove` command
 * @param[in] options Global CLI options
 * @param[in,out] vault Vault instance to update
 * @param[in] index Index of the first command-specific argument
 * @param[in] argc Number of command-line arguments
 * @param[in] argv Command-line argument array
 * @return int Process exit code
 */
int handle_remove(const GlobalOptions& options, Vault& vault, int index, int argc, char* argv[]) {
    if (index >= argc) {
        throw std::runtime_error("missing service name");
    }

    const std::string service = argv[index];
    std::string master_password = read_master_password(options, false);
    SecretGuard<std::string, wipe_string> master_password_guard(master_password);
    vault.remove_entry(master_password, service);
    std::cout << "Removed entry for " << service << '\n';
    return 0;
}

/**
 * @brief Handles the `clear` command
 * @param[in] options Global CLI options
 * @param[in,out] vault Vault instance to update
 * @param[in] index Index of the first command-specific argument
 * @param[in] argc Number of command-line arguments
 * @param[in] argv Command-line argument array
 * @return int Process exit code
 */
int handle_clear(const GlobalOptions& options, Vault& vault, int index, int argc, char* argv[]) {
    bool skip_confirmation = false;
    for (int i = index; i < argc; ++i) {
        const std::string argument = argv[i];
        if (argument == "--yes") {
            skip_confirmation = true;
            continue;
        }
        throw std::runtime_error("unknown option `" + argument + "`");
    }

    if (!skip_confirmation) {
        const std::string confirmation = read_line("Type `yes` to clear all vault entries: ");
        if (confirmation != "yes") {
            std::cout << "Clear cancelled." << '\n';
            return 0;
        }
    }

    std::string master_password = read_master_password(options, false);
    SecretGuard<std::string, wipe_string> master_password_guard(master_password);
    const int cleared_entries = vault.clear_entries(master_password);
    std::cout << "Cleared " << cleared_entries << " entr" << (cleared_entries == 1 ? "y" : "ies") << " from the vault" << '\n';
    return 0;
}

}  // namespace

/**
 * @brief Parses CLI arguments and dispatches the requested vault command
 * @param[in] argc Number of command-line arguments
 * @param[in] argv Command-line argument array
 * @return int Process exit code
 */
int main(int argc, char* argv[]) {
    try {
        if (argc < 2) {
            print_usage();
            return 1;
        }

        GlobalOptions options;
        int index = 1;

        while (index < argc) {
            const std::string argument = argv[index];
            if (argument == "--db") {
                if (index + 1 >= argc) {
                    throw std::runtime_error("missing value for --db");
                }
                options.db_path = argv[index + 1];
                index += 2;
                continue;
            }
            if (argument == "--master-password-env") {
                if (index + 1 >= argc) {
                    throw std::runtime_error("missing value for --master-password-env");
                }
                options.master_password_env = argv[index + 1];
                index += 2;
                continue;
            }
            if (argument == "--help" || argument == "-h") {
                print_usage();
                return 0;
            }
            break;
        }

        if (index >= argc) {
            print_usage();
            return 1;
        }

        const Command command = parse_command(argv[index++]);
        Vault vault(options.db_path);

        switch (command) {
            case Command::init:
                return handle_init(options, vault);
            case Command::add:
            case Command::set:
                return handle_add_or_set(command, options, vault, index, argc, argv);
            case Command::get:
                return handle_get(options, vault, index, argc, argv);
            case Command::list:
                return handle_list(options, vault);
            case Command::remove:
                return handle_remove(options, vault, index, argc, argv);
            case Command::clear:
                return handle_clear(options, vault, index, argc, argv);
        }

        throw std::runtime_error("unsupported command dispatch");
    } catch (const std::exception& error) {
        std::cerr << "Error: " << error.what() << '\n';
        return 1;
    }
}
