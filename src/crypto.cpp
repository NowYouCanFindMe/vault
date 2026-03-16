#include "crypto.h"

#include <argon2.h>
#include <openssl/crypto.h>
#include <openssl/evp.h>
#include <openssl/hmac.h>
#include <openssl/rand.h>

#include <iomanip>
#include <sstream>
#include <stdexcept>

namespace {

void require_openssl_success(int ok, const char* message) {
    if (ok != 1) {
        throw std::runtime_error(message);
    }
}

}  // namespace

Bytes random_bytes(std::size_t size) {
    Bytes bytes(size);
    if (size == 0) {
        return bytes;
    }

    require_openssl_success(RAND_bytes(bytes.data(), static_cast<int>(size)), "failed to generate random bytes");
    return bytes;
}

Bytes derive_key_pbkdf2_sha256(const std::string& password, const Bytes& salt, int iterations, std::size_t key_length) {
    Bytes key(key_length);
    const unsigned char* salt_ptr = salt.empty() ? nullptr : salt.data();

    require_openssl_success(
        PKCS5_PBKDF2_HMAC(
            password.c_str(),
            static_cast<int>(password.size()),
            salt_ptr,
            static_cast<int>(salt.size()),
            iterations,
            EVP_sha256(),
            static_cast<int>(key_length),
            key.data()),
        "failed to derive encryption key");

    return key;
}

Bytes derive_key_argon2id(
    const std::string& password,
    const Bytes& salt,
    std::uint32_t time_cost,
    std::uint32_t memory_cost_kib,
    std::uint32_t parallelism,
    std::size_t key_length) {
    Bytes key(key_length);
    const void* password_ptr = password.empty() ? nullptr : password.data();
    const void* salt_ptr = salt.empty() ? nullptr : salt.data();

    const int rc = argon2id_hash_raw(
        time_cost,
        memory_cost_kib,
        parallelism,
        password_ptr,
        password.size(),
        salt_ptr,
        salt.size(),
        key.data(),
        key.size());

    if (rc != ARGON2_OK) {
        throw std::runtime_error("failed to derive encryption key with Argon2id");
    }

    return key;
}

Bytes hmac_sha256(const Bytes& key, std::string_view data) {
    const unsigned char* key_ptr = key.empty() ? nullptr : key.data();
    unsigned int length = EVP_MAX_MD_SIZE;
    Bytes digest(length);

    if (HMAC(
            EVP_sha256(),
            key_ptr,
            static_cast<int>(key.size()),
            reinterpret_cast<const unsigned char*>(data.data()),
            data.size(),
            digest.data(),
            &length) == nullptr) {
        throw std::runtime_error("failed to calculate HMAC");
    }

    digest.resize(length);
    return digest;
}

Bytes hmac_sha256(const Bytes& key, const Bytes& data) {
    const unsigned char* key_ptr = key.empty() ? nullptr : key.data();
    const unsigned char* data_ptr = data.empty() ? nullptr : data.data();
    unsigned int length = EVP_MAX_MD_SIZE;
    Bytes digest(length);

    if (HMAC(
            EVP_sha256(),
            key_ptr,
            static_cast<int>(key.size()),
            data_ptr,
            data.size(),
            digest.data(),
            &length) == nullptr) {
        throw std::runtime_error("failed to calculate HMAC");
    }

    digest.resize(length);
    return digest;
}

EncryptedBlob encrypt_aes_256_gcm(const Bytes& key, const Bytes& plaintext, const Bytes& associated_data) {
    if (key.size() != 32) {
        throw std::runtime_error("AES-256-GCM requires a 32-byte key");
    }

    EVP_CIPHER_CTX* ctx = EVP_CIPHER_CTX_new();
    if (ctx == nullptr) {
        throw std::runtime_error("failed to allocate cipher context");
    }

    EncryptedBlob blob;
    blob.nonce = random_bytes(12);
    blob.ciphertext.resize(plaintext.size());
    blob.tag.resize(16);

    int length = 0;
    int ciphertext_length = 0;

    try {
        require_openssl_success(EVP_EncryptInit_ex(ctx, EVP_aes_256_gcm(), nullptr, nullptr, nullptr), "failed to initialize AES-GCM");
        require_openssl_success(EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_SET_IVLEN, static_cast<int>(blob.nonce.size()), nullptr), "failed to configure GCM nonce length");
        require_openssl_success(EVP_EncryptInit_ex(ctx, nullptr, nullptr, key.data(), blob.nonce.data()), "failed to set AES-GCM key");
        if (!associated_data.empty()) {
            require_openssl_success(
                EVP_EncryptUpdate(
                    ctx,
                    nullptr,
                    &length,
                    associated_data.data(),
                    static_cast<int>(associated_data.size())),
                "failed to authenticate associated data");
        }
        require_openssl_success(
            EVP_EncryptUpdate(
                ctx,
                blob.ciphertext.empty() ? nullptr : blob.ciphertext.data(),
                &length,
                plaintext.empty() ? nullptr : plaintext.data(),
                static_cast<int>(plaintext.size())),
            "failed to encrypt vault entry");
        ciphertext_length += length;
        require_openssl_success(EVP_EncryptFinal_ex(ctx, blob.ciphertext.data() + ciphertext_length, &length), "failed to finalize encryption");
        ciphertext_length += length;
        require_openssl_success(EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_GET_TAG, static_cast<int>(blob.tag.size()), blob.tag.data()), "failed to fetch GCM tag");
    } catch (...) {
        EVP_CIPHER_CTX_free(ctx);
        throw;
    }

    blob.ciphertext.resize(ciphertext_length);
    EVP_CIPHER_CTX_free(ctx);
    return blob;
}

Bytes decrypt_aes_256_gcm(const Bytes& key, const EncryptedBlob& blob, const Bytes& associated_data) {
    if (key.size() != 32) {
        throw std::runtime_error("AES-256-GCM requires a 32-byte key");
    }

    EVP_CIPHER_CTX* ctx = EVP_CIPHER_CTX_new();
    if (ctx == nullptr) {
        throw std::runtime_error("failed to allocate cipher context");
    }

    Bytes plaintext(blob.ciphertext.size());
    int length = 0;
    int plaintext_length = 0;

    try {
        require_openssl_success(EVP_DecryptInit_ex(ctx, EVP_aes_256_gcm(), nullptr, nullptr, nullptr), "failed to initialize AES-GCM");
        require_openssl_success(EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_SET_IVLEN, static_cast<int>(blob.nonce.size()), nullptr), "failed to configure GCM nonce length");
        require_openssl_success(EVP_DecryptInit_ex(ctx, nullptr, nullptr, key.data(), blob.nonce.data()), "failed to set AES-GCM key");
        if (!associated_data.empty()) {
            require_openssl_success(
                EVP_DecryptUpdate(
                    ctx,
                    nullptr,
                    &length,
                    associated_data.data(),
                    static_cast<int>(associated_data.size())),
                "failed to authenticate associated data");
        }
        require_openssl_success(
            EVP_DecryptUpdate(
                ctx,
                plaintext.empty() ? nullptr : plaintext.data(),
                &length,
                blob.ciphertext.empty() ? nullptr : blob.ciphertext.data(),
                static_cast<int>(blob.ciphertext.size())),
            "failed to decrypt vault entry");
        plaintext_length += length;
        require_openssl_success(EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_SET_TAG, static_cast<int>(blob.tag.size()), const_cast<unsigned char*>(blob.tag.data())), "failed to set GCM tag");

        if (EVP_DecryptFinal_ex(ctx, plaintext.data() + plaintext_length, &length) != 1) {
            throw std::runtime_error("vault entry could not be authenticated");
        }
        plaintext_length += length;
    } catch (...) {
        EVP_CIPHER_CTX_free(ctx);
        throw;
    }

    plaintext.resize(plaintext_length);
    EVP_CIPHER_CTX_free(ctx);
    return plaintext;
}

bool constant_time_equals(const Bytes& left, const Bytes& right) {
    if (left.size() != right.size()) {
        return false;
    }

    return CRYPTO_memcmp(left.data(), right.data(), left.size()) == 0;
}

std::string to_hex(const Bytes& bytes) {
    std::ostringstream stream;
    stream << std::hex << std::setfill('0');

    for (unsigned char byte : bytes) {
        stream << std::setw(2) << static_cast<int>(byte);
    }

    return stream.str();
}

Bytes from_hex(const std::string& hex) {
    if (hex.size() % 2 != 0) {
        throw std::runtime_error("invalid hex value in database");
    }

    Bytes bytes;
    bytes.reserve(hex.size() / 2);

    for (std::size_t i = 0; i < hex.size(); i += 2) {
        const std::string chunk = hex.substr(i, 2);
        unsigned int value = 0;
        std::istringstream stream(chunk);
        stream >> std::hex >> value;
        if (stream.fail()) {
            throw std::runtime_error("invalid hex value in database");
        }
        bytes.push_back(static_cast<unsigned char>(value));
    }

    return bytes;
}

void wipe(Bytes& bytes) {
    if (!bytes.empty()) {
        OPENSSL_cleanse(bytes.data(), bytes.size());
    }
    bytes.clear();
}
