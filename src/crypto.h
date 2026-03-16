/**
 * @file crypto.h
 * @brief Cryptographic types and helper function declarations
 * @copyright Copyright (c) 2026 Robert Mwaniki
 */

#pragma once

#include <cstddef>
#include <cstdint>
#include <string>
#include <string_view>
#include <vector>

using Bytes = std::vector<unsigned char>;

struct EncryptedBlob {
    Bytes nonce;
    Bytes ciphertext;
    Bytes tag;
};

Bytes random_bytes(std::size_t size);
Bytes derive_key_pbkdf2_sha256(const std::string& password, const Bytes& salt, int iterations, std::size_t key_length);
Bytes derive_key_argon2id(
    const std::string& password,
    const Bytes& salt,
    std::uint32_t time_cost,
    std::uint32_t memory_cost_kib,
    std::uint32_t parallelism,
    std::size_t key_length);
Bytes hmac_sha256(const Bytes& key, std::string_view data);
Bytes hmac_sha256(const Bytes& key, const Bytes& data);
EncryptedBlob encrypt_aes_256_gcm(const Bytes& key, const Bytes& plaintext, const Bytes& associated_data = {});
Bytes decrypt_aes_256_gcm(const Bytes& key, const EncryptedBlob& blob, const Bytes& associated_data = {});
bool constant_time_equals(const Bytes& left, const Bytes& right);
std::string to_hex(const Bytes& bytes);
Bytes from_hex(const std::string& hex);
void wipe(Bytes& bytes);
