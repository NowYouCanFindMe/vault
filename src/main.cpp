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
    std::string dbPath = "vault.db";
    std::optional<std::string> masterPasswordEnv;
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

std::string require_environment_value(const std::string& variableName) {
    const char* value = std::getenv(variableName.c_str());
    if (value == nullptr) {
        throw std::runtime_error("environment variable `" + variableName + "` is not set");
    }
    return value;
}

std::string read_master_password(const GlobalOptions& options, bool confirm) {
    if (options.masterPasswordEnv.has_value()) {
        return require_environment_value(*options.masterPasswordEnv);
    }

    if (confirm) {
        return read_hidden_with_confirmation("Master password: ", "Confirm master password: ");
    }

    return read_hidden("Master password: ");
}

std::string read_entry_password(const std::optional<std::string>& envVariable) {
    if (envVariable.has_value()) {
        return require_environment_value(*envVariable);
    }

    return read_hidden_with_confirmation("Entry password: ", "Confirm entry password: ");
}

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

VaultEntry read_entry_from_args(
    const std::string& service,
    int startIndex,
    int argc,
    char* argv[],
    std::optional<std::string>* entryPasswordEnv) {
    VaultEntry entry;
    entry.service = service;

    for (int i = startIndex; i < argc; ++i) {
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
            *entryPasswordEnv = argv[++i];
            continue;
        }

        throw std::runtime_error("unknown option `" + argument + "`");
    }

    if (entry.username.empty()) {
        entry.username = read_line("Username: ");
    }

    entry.password = read_entry_password(*entryPasswordEnv);
    return entry;
}

int handle_init(const GlobalOptions& options, Vault& vault) {
    std::string masterPassword = read_master_password(options, true);
    SecretGuard<std::string, wipe_string> masterPasswordGuard(masterPassword);
    vault.initialize(masterPassword);
    std::cout << "Vault initialized at " << options.dbPath << '\n';
    return 0;
}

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
    std::optional<std::string> entryPasswordEnv;
    VaultEntry entry = read_entry_from_args(service, index, argc, argv, &entryPasswordEnv);
    SecretGuard<std::string, wipe_string> entryPasswordGuard(entry.password);
    std::string masterPassword = read_master_password(options, false);
    SecretGuard<std::string, wipe_string> masterPasswordGuard(masterPassword);

    if (command == Command::add) {
        vault.add_entry(masterPassword, entry);
        std::cout << "Stored entry for " << entry.service << '\n';
    } else {
        vault.set_entry(masterPassword, entry);
        std::cout << "Updated entry for " << entry.service << '\n';
    }

    return 0;
}

int handle_get(const GlobalOptions& options, Vault& vault, int index, int argc, char* argv[]) {
    if (index >= argc) {
        throw std::runtime_error("missing service name");
    }

    const std::string service = argv[index];
    bool showPassword = false;
    for (int i = index + 1; i < argc; ++i) {
        const std::string argument = argv[i];
        if (argument == "--show-password") {
            showPassword = true;
            continue;
        }
        throw std::runtime_error("unknown option `" + argument + "`");
    }

    std::string masterPassword = read_master_password(options, false);
    SecretGuard<std::string, wipe_string> masterPasswordGuard(masterPassword);
    VaultEntry entry = vault.get_entry(masterPassword, service);
    SecretGuard<std::string, wipe_string> entryPasswordGuard(entry.password);

    std::cout << "Service: " << entry.service << '\n';
    std::cout << "Username: " << entry.username << '\n';
    if (showPassword) {
        std::cout << "Password: " << entry.password << '\n';
    } else {
        std::cout << "Password: [hidden; pass --show-password to reveal]" << '\n';
    }
    if (!entry.note.empty()) {
        std::cout << "Note: " << entry.note << '\n';
    }

    return 0;
}

int handle_list(const GlobalOptions& options, Vault& vault) {
    std::string masterPassword = read_master_password(options, false);
    SecretGuard<std::string, wipe_string> masterPasswordGuard(masterPassword);
    const auto services = vault.list_services(masterPassword);

    for (const auto& service : services) {
        std::cout << service << '\n';
    }

    return 0;
}

int handle_remove(const GlobalOptions& options, Vault& vault, int index, int argc, char* argv[]) {
    if (index >= argc) {
        throw std::runtime_error("missing service name");
    }

    const std::string service = argv[index];
    std::string masterPassword = read_master_password(options, false);
    SecretGuard<std::string, wipe_string> masterPasswordGuard(masterPassword);
    vault.remove_entry(masterPassword, service);
    std::cout << "Removed entry for " << service << '\n';
    return 0;
}

int handle_clear(const GlobalOptions& options, Vault& vault, int index, int argc, char* argv[]) {
    bool skipConfirmation = false;
    for (int i = index; i < argc; ++i) {
        const std::string argument = argv[i];
        if (argument == "--yes") {
            skipConfirmation = true;
            continue;
        }
        throw std::runtime_error("unknown option `" + argument + "`");
    }

    if (!skipConfirmation) {
        const std::string confirmation = read_line("Type `yes` to clear all vault entries: ");
        if (confirmation != "yes") {
            std::cout << "Clear cancelled." << '\n';
            return 0;
        }
    }

    std::string masterPassword = read_master_password(options, false);
    SecretGuard<std::string, wipe_string> masterPasswordGuard(masterPassword);
    const int clearedEntries = vault.clear_entries(masterPassword);
    std::cout << "Cleared " << clearedEntries << " entr" << (clearedEntries == 1 ? "y" : "ies") << " from the vault" << '\n';
    return 0;
}

}  // namespace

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
                options.dbPath = argv[index + 1];
                index += 2;
                continue;
            }
            if (argument == "--master-password-env") {
                if (index + 1 >= argc) {
                    throw std::runtime_error("missing value for --master-password-env");
                }
                options.masterPasswordEnv = argv[index + 1];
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
        Vault vault(options.dbPath);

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
