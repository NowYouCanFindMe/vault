#include "terminal.h"

#include <algorithm>
#include <iostream>
#include <stdexcept>

#include <termios.h>
#include <unistd.h>

std::string read_line(const std::string& prompt) {
    std::cout << prompt;
    std::cout.flush();

    std::string value;
    if (!std::getline(std::cin, value)) {
        throw std::runtime_error("failed to read input");
    }

    return value;
}

std::string read_hidden(const std::string& prompt) {
    std::cout << prompt;
    std::cout.flush();

    if (!isatty(STDIN_FILENO)) {
        std::string fallback;
        if (!std::getline(std::cin, fallback)) {
            throw std::runtime_error("failed to read input");
        }
        return fallback;
    }

    termios original {};
    if (tcgetattr(STDIN_FILENO, &original) != 0) {
        throw std::runtime_error("failed to read terminal settings");
    }

    termios updated = original;
    updated.c_lflag &= static_cast<unsigned long>(~ECHO);

    if (tcsetattr(STDIN_FILENO, TCSANOW, &updated) != 0) {
        throw std::runtime_error("failed to disable terminal echo");
    }

    std::string value;
    try {
        if (!std::getline(std::cin, value)) {
            throw std::runtime_error("failed to read input");
        }
        std::cout << '\n';
    } catch (...) {
        tcsetattr(STDIN_FILENO, TCSANOW, &original);
        throw;
    }

    if (tcsetattr(STDIN_FILENO, TCSANOW, &original) != 0) {
        throw std::runtime_error("failed to restore terminal settings");
    }

    return value;
}

std::string read_hidden_with_confirmation(const std::string& prompt, const std::string& confirm_prompt) {
    const std::string first = read_hidden(prompt);
    const std::string second = read_hidden(confirm_prompt);

    if (first != second) {
        throw std::runtime_error("entered values do not match");
    }

    return first;
}

void wipe_string(std::string& value) {
    std::fill(value.begin(), value.end(), '\0');
    value.clear();
}
