/**
 * @file terminal.h
 * @brief Terminal input helper function declarations
 * @copyright Copyright (c) 2026 Robert Mwaniki
 */

#pragma once

#include <string>

std::string read_line(const std::string& prompt);
std::string read_hidden(const std::string& prompt);
std::string read_hidden_with_confirmation(const std::string& prompt, const std::string& confirm_prompt);
void wipe_string(std::string& value);
