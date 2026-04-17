#pragma once

#include <string>
#include <vector>
#include <mutex>
#include <ctime>
#include <memory>

struct PeerInfo {
    std::string ip;
    std::string dplsec_name;
    std::string os_guess;
    std::string rsa_pub_key;
    time_t last_seen;
};

struct ChatSession {
    std::string session_id;
    PeerInfo peer;
    std::vector<std::string> message_history;
    std::mutex session_mutex;
    
    // Session AES key (generated once per session, reused for all messages)
    std::vector<unsigned char> session_aes_key;
    bool session_key_initialized;
};

class ChatControl {
public:
    bool add_peer(const PeerInfo& peer_info);
    bool remove_peer(const std::string& ip);
    PeerInfo get_peer(const std::string& ip);
    std::vector<PeerInfo> list_peers();
    std::shared_ptr<ChatSession> create_session(const PeerInfo& peer);
    std::shared_ptr<ChatSession> get_session(const std::string& peer_ip);
    bool destroy_session(const std::string& peer_ip);
    bool route_message(const std::string& session_id, const std::string& message_chunk);
    void update_last_seen(const std::string& ip);

    // UI Message Queue
    void add_ui_message(const std::string& json_msg);
    std::vector<std::string> pop_ui_messages();
    
    // Logout support
    void clear_all(); // Clears peers and sessions, but preserves laptop name

private:
    std::vector<PeerInfo> peer_table_;
    std::vector<std::shared_ptr<ChatSession>> active_sessions_;
    std::vector<std::string> pending_ui_messages_;
    std::mutex peer_table_mutex_;
    std::mutex active_sessions_mutex_;
    std::mutex ui_mutex_;
};
