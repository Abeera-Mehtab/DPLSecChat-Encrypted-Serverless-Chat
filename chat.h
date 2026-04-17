#pragma once

#include <string>
#include <vector>
#include <boost/asio.hpp>
#include "chat_control.h"
#include "crypto.h"

class Chat {
public:
    Chat(ChatControl* chat_control, Crypto* crypto);

    std::vector<std::string> fragment_message(const std::string& message);
    std::string reassemble_message(const std::vector<std::string>& chunks);
    bool send_message(const std::string& session_id, const std::string& message);
    
    // Changed to take an existing socket
    std::string receive_message_from_socket(boost::asio::ip::tcp::socket& socket);
    
    bool send_image(const std::string& session_id, const std::vector<unsigned char>& image_bytes);
    
    // Changed to take an existing socket
    std::vector<unsigned char> receive_image_from_socket(boost::asio::ip::tcp::socket& socket);
    
    std::vector<std::string> encrypt_chunks_parallel(const std::vector<std::string>& chunks, const std::vector<unsigned char>& aes_key, const std::vector<unsigned char>& iv);
    std::vector<std::string> decrypt_chunks_parallel(const std::vector<std::string>& chunks, const std::vector<unsigned char>& aes_key, const std::vector<unsigned char>& iv);
    
    // Removed start_peer_thread as it conflicts with main server

private:
    ChatControl* chat_control_;
    Crypto* crypto_;
};
