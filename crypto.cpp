#include "crypto.h"
#include <iostream>
#include <cstring>
#include <openssl/err.h>
#include <openssl/evp.h>
#include <openssl/pem.h>
#include <openssl/bio.h>
#include <openssl/rand.h>
#include <openssl/sha.h>
#include <openssl/buffer.h>

Crypto::Crypto() : pkey_(nullptr) {
    ERR_load_crypto_strings();
}

Crypto::~Crypto() {
    if (pkey_) {
        EVP_PKEY_free(pkey_);
    }
    // EVP_cleanup() is deprecated in 1.1.0+
    ERR_free_strings();
}

bool Crypto::init_rsa_keys() {
    EVP_PKEY_CTX *ctx = EVP_PKEY_CTX_new_id(EVP_PKEY_RSA, nullptr);
    if (!ctx) {
        std::cerr << "EVP_PKEY_CTX_new_id failed" << std::endl;
        return false;
    }

    if (EVP_PKEY_keygen_init(ctx) <= 0) {
        std::cerr << "EVP_PKEY_keygen_init failed" << std::endl;
        EVP_PKEY_CTX_free(ctx);
        return false;
    }

    if (EVP_PKEY_CTX_set_rsa_keygen_bits(ctx, 2048) <= 0) {
        std::cerr << "EVP_PKEY_CTX_set_rsa_keygen_bits failed" << std::endl;
        EVP_PKEY_CTX_free(ctx);
        return false;
    }

    if (EVP_PKEY_keygen(ctx, &pkey_) <= 0) {
        std::cerr << "EVP_PKEY_keygen failed" << std::endl;
        EVP_PKEY_CTX_free(ctx);
        return false;
    }

    EVP_PKEY_CTX_free(ctx);
    std::cout << "RSA key pair generated successfully" << std::endl;
    return true;
}

std::vector<unsigned char> Crypto::generate_aes_key() {
    std::vector<unsigned char> aes_key(32);
    if (RAND_bytes(aes_key.data(), (int)aes_key.size()) != 1) {
        std::cerr << "Failed to generate AES key" << std::endl;
        return std::vector<unsigned char>();
    }
    return aes_key;
}

std::vector<unsigned char> Crypto::rsa_encrypt(EVP_PKEY* peer_pub_key, const std::vector<unsigned char>& data) {
    if (!peer_pub_key || data.empty()) {
        return std::vector<unsigned char>();
    }

    EVP_PKEY_CTX *ctx = EVP_PKEY_CTX_new(peer_pub_key, nullptr);
    if (!ctx) {
        std::cerr << "EVP_PKEY_CTX_new failed" << std::endl;
        return std::vector<unsigned char>();
    }

    if (EVP_PKEY_encrypt_init(ctx) <= 0) {
        std::cerr << "EVP_PKEY_encrypt_init failed" << std::endl;
        EVP_PKEY_CTX_free(ctx);
        return std::vector<unsigned char>();
    }

    if (EVP_PKEY_CTX_set_rsa_padding(ctx, RSA_PKCS1_OAEP_PADDING) <= 0) {
        std::cerr << "EVP_PKEY_CTX_set_rsa_padding failed" << std::endl;
        EVP_PKEY_CTX_free(ctx);
        return std::vector<unsigned char>();
    }

    size_t outlen;
    if (EVP_PKEY_encrypt(ctx, nullptr, &outlen, data.data(), data.size()) <= 0) {
        std::cerr << "EVP_PKEY_encrypt (size) failed" << std::endl;
        EVP_PKEY_CTX_free(ctx);
        return std::vector<unsigned char>();
    }

    std::vector<unsigned char> encrypted(outlen);
    if (EVP_PKEY_encrypt(ctx, encrypted.data(), &outlen, data.data(), data.size()) <= 0) {
        std::cerr << "EVP_PKEY_encrypt failed" << std::endl;
        EVP_PKEY_CTX_free(ctx);
        return std::vector<unsigned char>();
    }

    EVP_PKEY_CTX_free(ctx);
    encrypted.resize(outlen);
    return encrypted;
}

std::vector<unsigned char> Crypto::rsa_decrypt(const std::vector<unsigned char>& data) {
    if (!pkey_ || data.empty()) {
        return std::vector<unsigned char>();
    }

    EVP_PKEY_CTX *ctx = EVP_PKEY_CTX_new(pkey_, nullptr);
    if (!ctx) {
        std::cerr << "EVP_PKEY_CTX_new failed" << std::endl;
        return std::vector<unsigned char>();
    }

    if (EVP_PKEY_decrypt_init(ctx) <= 0) {
        std::cerr << "EVP_PKEY_decrypt_init failed" << std::endl;
        EVP_PKEY_CTX_free(ctx);
        return std::vector<unsigned char>();
    }

    if (EVP_PKEY_CTX_set_rsa_padding(ctx, RSA_PKCS1_OAEP_PADDING) <= 0) {
        std::cerr << "EVP_PKEY_CTX_set_rsa_padding failed" << std::endl;
        EVP_PKEY_CTX_free(ctx);
        return std::vector<unsigned char>();
    }

    size_t outlen;
    if (EVP_PKEY_decrypt(ctx, nullptr, &outlen, data.data(), data.size()) <= 0) {
        std::cerr << "EVP_PKEY_decrypt (size) failed" << std::endl;
        EVP_PKEY_CTX_free(ctx);
        return std::vector<unsigned char>();
    }

    std::vector<unsigned char> decrypted(outlen);
    if (EVP_PKEY_decrypt(ctx, decrypted.data(), &outlen, data.data(), data.size()) <= 0) {
        std::cerr << "EVP_PKEY_decrypt failed" << std::endl;
        EVP_PKEY_CTX_free(ctx);
        return std::vector<unsigned char>();
    }

    EVP_PKEY_CTX_free(ctx);
    decrypted.resize(outlen);
    return decrypted;
}

std::vector<unsigned char> Crypto::aes_gcm_encrypt(
    const std::vector<unsigned char>& aes_key,
    const std::vector<unsigned char>& iv,
    const std::vector<unsigned char>& plaintext,
    std::vector<unsigned char>& tag
) {
    if (aes_key.size() != 32 || iv.size() != 12 || plaintext.empty()) {
        return std::vector<unsigned char>();
    }
    
    EVP_CIPHER_CTX* ctx = EVP_CIPHER_CTX_new();
    if (!ctx) return std::vector<unsigned char>();
    
    if (!EVP_EncryptInit_ex(ctx, EVP_aes_256_gcm(), nullptr, nullptr, nullptr)) {
        EVP_CIPHER_CTX_free(ctx);
        return std::vector<unsigned char>();
    }
    
    if (!EVP_EncryptInit_ex(ctx, nullptr, nullptr, aes_key.data(), iv.data())) {
        EVP_CIPHER_CTX_free(ctx);
        return std::vector<unsigned char>();
    }
    
    std::vector<unsigned char> ciphertext(plaintext.size());
    int len = 0;
    
    if (!EVP_EncryptUpdate(ctx, ciphertext.data(), &len, plaintext.data(), (int)plaintext.size())) {
        EVP_CIPHER_CTX_free(ctx);
        return std::vector<unsigned char>();
    }
    
    int ciphertext_len = len;
    
    if (!EVP_EncryptFinal_ex(ctx, ciphertext.data() + len, &len)) {
        EVP_CIPHER_CTX_free(ctx);
        return std::vector<unsigned char>();
    }
    ciphertext_len += len;
    
    tag.resize(16); // EVP_GCM_TLS_TAG_LEN is usually 16
    if (!EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_GET_TAG, 16, tag.data())) {
        EVP_CIPHER_CTX_free(ctx);
        return std::vector<unsigned char>();
    }
    
    EVP_CIPHER_CTX_free(ctx);
    ciphertext.resize(ciphertext_len);
    return ciphertext;
}

std::vector<unsigned char> Crypto::aes_gcm_decrypt(
    const std::vector<unsigned char>& aes_key,
    const std::vector<unsigned char>& iv,
    const std::vector<unsigned char>& ciphertext,
    const std::vector<unsigned char>& tag
) {
    if (aes_key.size() != 32 || iv.size() != 12 || ciphertext.empty() || tag.empty()) {
        return std::vector<unsigned char>();
    }
    
    EVP_CIPHER_CTX* ctx = EVP_CIPHER_CTX_new();
    if (!ctx) return std::vector<unsigned char>();
    
    if (!EVP_DecryptInit_ex(ctx, EVP_aes_256_gcm(), nullptr, nullptr, nullptr)) {
        EVP_CIPHER_CTX_free(ctx);
        return std::vector<unsigned char>();
    }
    
    if (!EVP_DecryptInit_ex(ctx, nullptr, nullptr, aes_key.data(), iv.data())) {
        EVP_CIPHER_CTX_free(ctx);
        return std::vector<unsigned char>();
    }
    
    if (!EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_SET_TAG, (int)tag.size(), (void*)tag.data())) {
        EVP_CIPHER_CTX_free(ctx);
        return std::vector<unsigned char>();
    }
    
    std::vector<unsigned char> plaintext(ciphertext.size());
    int len = 0;
    
    if (!EVP_DecryptUpdate(ctx, plaintext.data(), &len, ciphertext.data(), (int)ciphertext.size())) {
        EVP_CIPHER_CTX_free(ctx);
        return std::vector<unsigned char>();
    }
    
    int plaintext_len = len;
    
    if (!EVP_DecryptFinal_ex(ctx, plaintext.data() + len, &len)) {
        std::cerr << "Decryption failed or tag mismatch" << std::endl;
        EVP_CIPHER_CTX_free(ctx);
        return std::vector<unsigned char>();
    }
    plaintext_len += len;
    
    EVP_CIPHER_CTX_free(ctx);
    plaintext.resize(plaintext_len);
    return plaintext;
}

std::vector<unsigned char> Crypto::generate_unique_iv() {
    std::vector<unsigned char> iv(12);
    if (RAND_bytes(iv.data(), (int)iv.size()) != 1) {
        return std::vector<unsigned char>();
    }
    return iv;
}

std::string Crypto::serialize_rsa_public_key() {
    if (!pkey_) return "";
    
    BIO* bio = BIO_new(BIO_s_mem());
    if (!bio) return "";
    
    if (!PEM_write_bio_PUBKEY(bio, pkey_)) {
        BIO_free(bio);
        return "";
    }
    
    char* key_str = nullptr;
    long key_len = BIO_get_mem_data(bio, &key_str);
    std::string serialized_key(key_str, key_len);
    
    BIO_free(bio);
    return serialized_key;
}

EVP_PKEY* Crypto::deserialize_rsa_public_key(const std::string& key_str) {
    if (key_str.empty()) return nullptr;
    
    BIO* bio = BIO_new_mem_buf(key_str.c_str(), (int)key_str.size());
    if (!bio) return nullptr;
    
    EVP_PKEY* pkey = PEM_read_bio_PUBKEY(bio, nullptr, nullptr, nullptr);
    BIO_free(bio);
    return pkey;
}

std::string Crypto::sha1(const std::string& input) {
    unsigned char hash[SHA_DIGEST_LENGTH];
    EVP_MD_CTX* ctx = EVP_MD_CTX_new();
    EVP_DigestInit_ex(ctx, EVP_sha1(), nullptr);
    EVP_DigestUpdate(ctx, input.c_str(), input.length());
    unsigned int len = 0;
    EVP_DigestFinal_ex(ctx, hash, &len);
    EVP_MD_CTX_free(ctx);
    
    return std::string((char*)hash, len);
}

std::string Crypto::base64_encode(const std::vector<unsigned char>& input) {
    BIO *bio, *b64;
    BUF_MEM *bufferPtr;

    b64 = BIO_new(BIO_f_base64());
    bio = BIO_new(BIO_s_mem());
    bio = BIO_push(b64, bio);

    BIO_set_flags(bio, BIO_FLAGS_BASE64_NO_NL);
    BIO_write(bio, input.data(), (int)input.size());
    BIO_flush(bio);
    BIO_get_mem_ptr(bio, &bufferPtr);

    std::string result(bufferPtr->data, bufferPtr->length);
    BIO_free_all(bio);

    return result;
}
