#pragma once

#include <string>
#include <vector>
#include <openssl/evp.h>
#include <openssl/aes.h>

class Crypto {
public:
    Crypto();
    ~Crypto();

    bool init_rsa_keys();
    std::vector<unsigned char> generate_aes_key();
    std::vector<unsigned char> rsa_encrypt(EVP_PKEY* peer_pub_key, const std::vector<unsigned char>& data);
    std::vector<unsigned char> rsa_decrypt(const std::vector<unsigned char>& data);
    std::vector<unsigned char> aes_gcm_encrypt(const std::vector<unsigned char>& aes_key, const std::vector<unsigned char>& iv, const std::vector<unsigned char>& plaintext, std::vector<unsigned char>& tag);
    std::vector<unsigned char> aes_gcm_decrypt(const std::vector<unsigned char>& aes_key, const std::vector<unsigned char>& iv, const std::vector<unsigned char>& ciphertext, const std::vector<unsigned char>& tag);
    std::vector<unsigned char> generate_unique_iv();
    std::string serialize_rsa_public_key();
    EVP_PKEY* deserialize_rsa_public_key(const std::string& key_str);
    
    // Helpers for WebSocket
    static std::string sha1(const std::string& input);
    static std::string base64_encode(const std::vector<unsigned char>& input);

private:
    EVP_PKEY* pkey_;
};
