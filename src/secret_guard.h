/**
 * @file secret_guard.h
 * @brief RAII helper for wiping secret values on scope exit
 * @copyright Copyright (c) 2026 Robert Mwaniki
 */

#pragma once

template <typename T, void (*WipeFn)(T&)>
class SecretGuard {
  public:
    explicit SecretGuard(T& value) : value_(value) {}
    ~SecretGuard() { WipeFn(value_); }

    SecretGuard(const SecretGuard&) = delete;
    SecretGuard& operator=(const SecretGuard&) = delete;

  private:
    T& value_;
};
