#include "chat_control.h"
#include <iostream>
#include <algorithm>
#include <ctime>

bool ChatControl::add_peer(const PeerInfo& peer_info) {
    std::lock_guard<std::mutex> lock(peer_table_mutex_);
    
    // Check if peer already exists
    auto it = std::find_if(peer_table_.begin(), peer_table_.end(),
        [&peer_info](const PeerInfo& p) { return p.ip == peer_info.ip; });
    
    if (it != peer_table_.end()) {
        // Update existing peer
        *it = peer_info;
        return true;
    }
    
    // Add new peer
    peer_table_.push_back(peer_info);
    return true;
}

bool ChatControl::remove_peer(const std::string& ip) {
    std::lock_guard<std::mutex> lock(peer_table_mutex_);
    
    auto it = std::find_if(peer_table_.begin(), peer_table_.end(),
        [&ip](const PeerInfo& p) { return p.ip == ip; });
    
    if (it != peer_table_.end()) {
        peer_table_.erase(it);
        return true;
    }
    
    return false;
}

PeerInfo ChatControl::get_peer(const std::string& ip) {
    std::lock_guard<std::mutex> lock(peer_table_mutex_);
    
    auto it = std::find_if(peer_table_.begin(), peer_table_.end(),
        [&ip](const PeerInfo& p) { return p.ip == ip; });
    
    if (it != peer_table_.end()) {
        return *it;
    }
    
    return PeerInfo{};
}

std::vector<PeerInfo> ChatControl::list_peers() {
    std::lock_guard<std::mutex> lock(peer_table_mutex_);
    return peer_table_;
}

std::shared_ptr<ChatSession> ChatControl::create_session(const PeerInfo& peer) {
    std::lock_guard<std::mutex> lock(active_sessions_mutex_);
    
    // Check if session already exists
    auto it = std::find_if(active_sessions_.begin(), active_sessions_.end(),
        [&peer](const std::shared_ptr<ChatSession>& session) {
            return session->peer.ip == peer.ip;
        });
    
    if (it != active_sessions_.end()) {
        return *it;
    }
    
    // Create new session
    auto session = std::make_shared<ChatSession>();
    session->session_id = peer.ip; // Use IP as session ID
    session->peer = peer;
    session->session_key_initialized = false;
    active_sessions_.push_back(session);
    
    return session;
}

std::shared_ptr<ChatSession> ChatControl::get_session(const std::string& peer_ip) {
    std::lock_guard<std::mutex> lock(active_sessions_mutex_);
    
    auto it = std::find_if(active_sessions_.begin(), active_sessions_.end(),
        [&peer_ip](const std::shared_ptr<ChatSession>& session) {
            return session->peer.ip == peer_ip;
        });
    
    if (it != active_sessions_.end()) {
        return *it;
    }
    
    return nullptr;
}

bool ChatControl::destroy_session(const std::string& peer_ip) {
    std::lock_guard<std::mutex> lock(active_sessions_mutex_);
    
    auto it = std::find_if(active_sessions_.begin(), active_sessions_.end(),
        [&peer_ip](const std::shared_ptr<ChatSession>& session) {
            return session->peer.ip == peer_ip;
        });
    
    if (it != active_sessions_.end()) {
        active_sessions_.erase(it);
        return true;
    }
    
    return false;
}

bool ChatControl::route_message(const std::string& session_id, const std::string& message_chunk) {
    std::lock_guard<std::mutex> lock(active_sessions_mutex_);
    
    auto it = std::find_if(active_sessions_.begin(), active_sessions_.end(),
        [&session_id](const std::shared_ptr<ChatSession>& session) {
            return session->session_id == session_id;
        });
    
    if (it != active_sessions_.end()) {
        std::lock_guard<std::mutex> session_lock((*it)->session_mutex);
        (*it)->message_history.push_back(message_chunk);
        return true;
    }
    
    return false;
}

void ChatControl::update_last_seen(const std::string& ip) {
    std::lock_guard<std::mutex> lock(peer_table_mutex_);
    
    auto it = std::find_if(peer_table_.begin(), peer_table_.end(),
        [&ip](const PeerInfo& p) { return p.ip == ip; });
    
    if (it != peer_table_.end()) {
        it->last_seen = time(nullptr);
    }
}

void ChatControl::add_ui_message(const std::string& json_msg) {
    std::lock_guard<std::mutex> lock(ui_mutex_);
    pending_ui_messages_.push_back(json_msg);
}

std::vector<std::string> ChatControl::pop_ui_messages() {
    std::lock_guard<std::mutex> lock(ui_mutex_);
    std::vector<std::string> msgs = std::move(pending_ui_messages_);
    pending_ui_messages_.clear();
    return msgs;
}

void ChatControl::clear_all() {
    // Clear all peers and sessions (logout), but preserve laptop name
    // Laptop name is stored separately and persists across sessions
    std::lock_guard<std::mutex> lock1(peer_table_mutex_);
    std::lock_guard<std::mutex> lock2(active_sessions_mutex_);
    std::lock_guard<std::mutex> lock3(ui_mutex_);
    
    peer_table_.clear();
    active_sessions_.clear();
    pending_ui_messages_.clear();
}

