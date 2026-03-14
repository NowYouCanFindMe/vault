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
