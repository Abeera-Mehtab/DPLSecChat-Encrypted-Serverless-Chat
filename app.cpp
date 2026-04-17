#include <iostream>
#include <string>
#include <vector>
#include <thread>
#include <algorithm>
#include <boost/asio.hpp>
#include <boost/json.hpp>
#include <fstream>
#include <sstream>
#include <memory>
#include <atomic>
#include <filesystem>
#include "crypto.h"
#include "chat_control.h"
#include "chat.h"

#ifdef _WIN32
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <winsock2.h>
#include <iphlpapi.h>
#include <limits.h>
#define MAX_PATH_LEN MAX_PATH
#else
#include <unistd.h>
#include <limits.h>
#include <sys/param.h>
#include <sys/types.h>
#include <arpa/inet.h>
#include <ifaddrs.h>
#include <netinet/in.h>
#define MAX_PATH_LEN PATH_MAX
#endif

using boost::asio::ip::tcp;

std::atomic<bool> scanning_requested(false);

void scan_lan(ChatControl& chat_control);
std::string detect_local_ip();
std::string get_local_name();
std::string fallback_ip_from_user();
std::vector<std::pair<std::string, std::string>> list_ipv4_addrs();
void select_ip_interactive();

static const char* fallback_main_html =
"<!DOCTYPE html><html><head><meta charset='UTF-8'><title>DPLSec Chat</title></head>"
"<body><h2>DPLSec Chat</h2><p>Open Chat.html from the same server.</p></body></html>";
static const char* fallback_chat_html =
"<!DOCTYPE html><html><head><meta charset='UTF-8'><title>Chat</title></head>"
"<body><h2>Chat</h2><p>UI assets missing. Ensure Main.html and Chat.html are next to the exe.</p></body></html>";

static Crypto* g_crypto = nullptr;
static std::string g_local_name;
static std::string g_selected_ip;

// Persist laptop name to file
void save_laptop_name(const std::string& name) {
    try {
        std::ofstream file("laptop_name.txt");
        if (file.is_open()) {
            file << name;
            file.close();
        }
    } catch (...) {
        // Ignore errors when saving name
    }
}

// Load laptop name from file, or return default
std::string load_laptop_name() {
    try {
        std::ifstream file("laptop_name.txt");
        if (file.is_open()) {
            std::string name;
            std::getline(file, name);
            file.close();
            if (!name.empty()) {
                return name;
            }
        }
    } catch (...) {
        // If file doesn't exist or error, return default
    }
    return get_local_name(); // Return default system name
}

std::string get_local_name() {
#ifdef _WIN32
    char nameBuf[256];
    DWORD size = sizeof(nameBuf);
    if (GetComputerNameA(nameBuf, &size)) {
        return std::string(nameBuf);
    }
#else
    char nameBuf[256];
    if (gethostname(nameBuf, sizeof(nameBuf)) == 0) {
        return std::string(nameBuf);
    }
#endif
    return "MyLaptop";
}

std::string load_embedded_resource(const char* res_name) {
#ifdef _WIN32
    HMODULE hMod = GetModuleHandleA(nullptr);
    HRSRC hRes = FindResourceA(hMod, res_name, RT_RCDATA);
    if (!hRes) return "";
    HGLOBAL hData = LoadResource(hMod, hRes);
    if (!hData) return "";
    DWORD size = SizeofResource(hMod, hRes);
    const char* ptr = reinterpret_cast<const char*>(LockResource(hData));
    if (!ptr || size == 0) return "";
    return std::string(ptr, ptr + size);
#else
    // Linux: Resources are loaded from filesystem
    (void)res_name;
    return "";
#endif
}

// Helper to get header value
std::string get_header_value(const std::string& request, const std::string& header_name) {
    size_t header_pos = request.find(header_name + ": ");
    if (header_pos == std::string::npos) return "";
    size_t value_start = header_pos + header_name.length() + 2;
    size_t value_end = request.find("\r\n", value_start);
    if (value_end == std::string::npos) return "";
    return request.substr(value_start, value_end - value_start);
}

// HTTP Server Implementation
void handle_http_request(boost::asio::ip::tcp::socket& socket, const std::string& request) {
    // Parse the request
    std::string path = "/Main.html";
    size_t path_start = request.find("GET ");
    if (path_start != std::string::npos) {
        size_t path_end = request.find(" ", path_start + 4);
        if (path_end != std::string::npos) {
            path = request.substr(path_start + 4, path_end - path_start - 4);
            size_t qpos = path.find('?');
            if (qpos != std::string::npos) {
                path = path.substr(0, qpos);
            }
            if (path == "/" || path == "/main.html" || path == "/Main.html") {
                path = "/Main.html";
            } else if (path == "/chat.html" || path == "/Chat.html") {
                path = "/Chat.html";
            } else if (path == "/api/info") {
                // Peer discovery endpoint - returns service info and laptop name
                // RSA key exchange happens separately via /api/key when Chat button is clicked
                std::string ip = detect_local_ip();
                boost::json::object info;
                info["ip"] = ip;
                info["name"] = g_local_name;
#ifdef _WIN32
                info["os"] = "Windows";
#else
                info["os"] = "Linux";
#endif
                info["service"] = "DPLSecChat";
                // Note: RSA key is NOT sent during peer discovery for security
                // Key exchange happens when user clicks "Chat" button and fetches /api/key
                std::string body = boost::json::serialize(info);
                std::string response = "HTTP/1.1 200 OK\r\n";
                response += "Content-Type: application/json; charset=UTF-8\r\n";
                response += "Content-Length: " + std::to_string(body.size()) + "\r\n";
                response += "Connection: close\r\n\r\n";
                response += body;
                boost::asio::write(socket, boost::asio::buffer(response));
                return;
            } else if (path == "/api/key") {
                // RSA key exchange endpoint - called when Chat button is clicked
                std::string pub = g_crypto ? g_crypto->serialize_rsa_public_key() : "";
                boost::json::object key_info;
                key_info["rsa_pub_key"] = pub;
                std::string body = boost::json::serialize(key_info);
                std::string response = "HTTP/1.1 200 OK\r\n";
                response += "Content-Type: application/json; charset=UTF-8\r\n";
                response += "Content-Length: " + std::to_string(body.size()) + "\r\n";
                response += "Connection: close\r\n\r\n";
                response += body;
                boost::asio::write(socket, boost::asio::buffer(response));
                return;
            }
        }
    }

    // Read the file
    std::ifstream file("." + path, std::ios::binary);
    std::string content;
    bool is_html = true;
    std::string filename = path.substr(1);
    if (file.is_open()) {
        std::ostringstream oss;
        oss << file.rdbuf();
        content = oss.str();
        file.close();
            } else {
                // Try to find file in executable directory
                std::filesystem::path exe_dir;
#ifdef _WIN32
                char exe_path_buf[MAX_PATH_LEN];
                if (GetModuleFileNameA(nullptr, exe_path_buf, MAX_PATH_LEN) != 0) {
                    exe_dir = std::filesystem::path(exe_path_buf).parent_path();
                }
#else
                char exe_path_buf[MAX_PATH_LEN];
                ssize_t len = readlink("/proc/self/exe", exe_path_buf, sizeof(exe_path_buf) - 1);
                if (len != -1) {
                    exe_path_buf[len] = '\0';
                    exe_dir = std::filesystem::path(exe_path_buf).parent_path();
                }
#endif
                if (!exe_dir.empty()) {
                    std::filesystem::path alt = exe_dir / path.substr(1);
                    std::ifstream alt_file(alt.string(), std::ios::binary);
                    if (alt_file.is_open()) {
                        std::ostringstream oss;
                        oss << alt_file.rdbuf();
                        content = oss.str();
                        alt_file.close();
                    } else {
                        if (filename == "Main.html") {
                            content = load_embedded_resource("MAINHTML");
                            if (content.empty()) content = std::string(fallback_main_html);
                        } else if (filename == "Chat.html") {
                            content = load_embedded_resource("CHATHTML");
                            if (content.empty()) content = std::string(fallback_chat_html);
                        } else {
                            std::string response = "HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
                            boost::asio::write(socket, boost::asio::buffer(response));
                            return;
                        }
                    }
                } else {
                    if (filename == "Main.html") {
                        content = load_embedded_resource("MAINHTML");
                        if (content.empty()) content = std::string(fallback_main_html);
                    } else if (filename == "Chat.html") {
                        content = load_embedded_resource("CHATHTML");
                        if (content.empty()) content = std::string(fallback_chat_html);
                    } else {
                        std::string response = "HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
                        boost::asio::write(socket, boost::asio::buffer(response));
                        return;
                    }
                }
            }

    // Send response
    std::string response = "HTTP/1.1 200 OK\r\n";
    response += "Content-Type: text/html; charset=UTF-8\r\n";
    response += "Content-Length: " + std::to_string(content.length()) + "\r\n";
    response += "Connection: close\r\n\r\n";
    response += content;

    boost::asio::write(socket, boost::asio::buffer(response));
}

// Helper to parse JSON value manually
std::string get_json_value(const std::string& json, const std::string& key) {
    std::string key_pattern = "\"" + key + "\":\"";
    size_t start = json.find(key_pattern);
    if (start == std::string::npos) return "";
    start += key_pattern.length();
    size_t end = start;
    while (end < json.length()) {
        if (json[end] == '"' && json[end-1] != '\\') break;
        end++;
    }
    return json.substr(start, end - start);
}

// WebSocket Read Loop
void websocket_read_loop(tcp::socket& socket, ChatControl& chat_control, Chat& chat) {
    try {
        while (true) {
            unsigned char header[2];
            boost::system::error_code ec;
            boost::asio::read(socket, boost::asio::buffer(header, 2), ec);
            if (ec) break;
            
            // ... (frame parsing logic)
            int opcode = header[0] & 0x0F;
            bool masked = (header[1] & 0x80) != 0;
            uint64_t payload_len = header[1] & 0x7F;

            if (opcode == 8) break; // Close

            if (payload_len == 126) {
                unsigned short len16;
                boost::asio::read(socket, boost::asio::buffer(&len16, 2), ec);
                if (ec) break;
                payload_len = ntohs(len16);
            } else if (payload_len == 127) {
                // Read 64-bit length (network byte order, big-endian)
                unsigned char len_bytes[8];
                boost::asio::read(socket, boost::asio::buffer(len_bytes, 8), ec);
                if (ec) break;
                // Convert from network byte order (big-endian) to host byte order
                payload_len = (static_cast<uint64_t>(len_bytes[0]) << 56) |
                              (static_cast<uint64_t>(len_bytes[1]) << 48) |
                              (static_cast<uint64_t>(len_bytes[2]) << 40) |
                              (static_cast<uint64_t>(len_bytes[3]) << 32) |
                              (static_cast<uint64_t>(len_bytes[4]) << 24) |
                              (static_cast<uint64_t>(len_bytes[5]) << 16) |
                              (static_cast<uint64_t>(len_bytes[6]) << 8) |
                              static_cast<uint64_t>(len_bytes[7]);
            }

            std::vector<unsigned char> masking_key(4);
            if (masked) {
                boost::asio::read(socket, boost::asio::buffer(masking_key), ec);
                if (ec) break;
            }

            std::vector<unsigned char> payload(payload_len);
            boost::asio::read(socket, boost::asio::buffer(payload), ec);
            if (ec) break;

            if (masked) {
                for (size_t i = 0; i < payload_len; ++i) {
                    payload[i] ^= masking_key[i % 4];
                }
            }

            if (opcode == 1) { // Text frame
                std::string msg(payload.begin(), payload.end());
                
                try {
                    boost::json::value jv = boost::json::parse(msg);
                    boost::json::object& obj = jv.as_object();
                    
                    std::string type;
                    if (obj.contains("type") && obj["type"].is_string()) {
                        type = boost::json::value_to<std::string>(obj["type"]);
                    }
                    
                    if (type == "send") {
                        std::cout << "WS: send request received" << std::endl;
                        std::string to_ip;
                        if (obj.contains("to") && obj["to"].is_string()) {
                            to_ip = boost::json::value_to<std::string>(obj["to"]);
                        }
                        
                        std::string content;
                        if (obj.contains("message") && obj["message"].is_string()) {
                            content = boost::json::value_to<std::string>(obj["message"]);
                        }
                        
                        if (!to_ip.empty() && !content.empty()) {
                            std::cout << "WS: preparing to send to " << to_ip << std::endl;
                            PeerInfo peer = chat_control.get_peer(to_ip);
                            // If peer not found or RSA key missing, fetch it via /api/key endpoint
                            if (peer.ip.empty() || peer.rsa_pub_key.empty()) {
                                std::cout << "WS: peer info missing or RSA key absent, fetching /api/key" << std::endl;
                                try {
                                    boost::asio::io_context io;
                                    tcp::socket s(io);
                                    tcp::resolver r(io);
                                    boost::system::error_code ec;
                                    boost::asio::connect(s, r.resolve(to_ip, "5555"), ec);
                                    if (!ec) {
                                        // Fetch RSA public key from /api/key endpoint (key exchange happens here)
                                        std::string req = "GET /api/key HTTP/1.1\r\nHost: " + to_ip + "\r\nConnection: close\r\n\r\n";
                                        boost::asio::write(s, boost::asio::buffer(req));
                                        boost::asio::streambuf buf;
                                        boost::asio::read_until(s, buf, "\r\n\r\n", ec);
                                        try { boost::asio::read(s, buf, ec); } catch (...) {}
                                        
                                        // Extract HTTP response body (skip headers)
                                        std::ostringstream full_oss;
                                        full_oss << &buf;
                                        std::string full_response = full_oss.str();
                                        
                                        // Find the body start (after \r\n\r\n)
                                        size_t body_start = full_response.find("\r\n\r\n");
                                        std::string body = (body_start != std::string::npos) 
                                            ? full_response.substr(body_start + 4) 
                                            : "";
                                        
                        if (!body.empty()) {
                            try {
                                auto o = boost::json::parse(body).as_object();
                                if (o.contains("rsa_pub_key") && o.at("rsa_pub_key").is_string()) {
                                    // Initialize peer if it was empty
                                    if (peer.ip.empty()) {
                                        peer.ip = to_ip;
                                        peer.dplsec_name = "Unknown";
                                        peer.os_guess = "Unknown";
                                        peer.last_seen = time(nullptr);
                                    }
                                    // Set RSA key
                                    peer.rsa_pub_key = boost::json::value_to<std::string>(o.at("rsa_pub_key"));
                                    std::cout << "WS: RSA key fetched, length=" << peer.rsa_pub_key.size() << std::endl;
                                    chat_control.add_peer(peer);
                                }
                            } catch (...) {}
                        }
                    }
                } catch (...) {}
                            }
                            // Now send message if we have the peer and RSA key
                            peer = chat_control.get_peer(to_ip); // Refresh peer info
                            if (!peer.ip.empty() && !peer.rsa_pub_key.empty()) {
                                std::cout << "WS: creating session for " << to_ip << std::endl;
                                chat_control.create_session(peer);
                                std::cout << "WS: sending message to " << to_ip << std::endl;
                                chat.send_message(to_ip, content);
                                std::cout << "WS: send request completed" << std::endl;
                            }
                        }
                    } else if (type == "start_scan") {
                        scanning_requested.store(true);
                        // Note: scan_lan thread is detached as it's a long-running background task
                        // For better resource management, consider using a thread pool in production
                        std::thread(scan_lan, std::ref(chat_control)).detach();
                    } else if (type == "send_image") {
                        std::cout << "WS: send_image request received" << std::endl;
                        std::string to_ip;
                        if (obj.contains("to") && obj["to"].is_string()) {
                            to_ip = boost::json::value_to<std::string>(obj["to"]);
                        }
                        std::string image_b64;
                        if (obj.contains("image") && obj["image"].is_string()) {
                            image_b64 = boost::json::value_to<std::string>(obj["image"]);
                        }
                        if (!to_ip.empty() && !image_b64.empty()) {
                            std::cout << "WS: decoding base64 image for " << to_ip << std::endl;
                            std::vector<unsigned char> bytes;
                            bytes.reserve(image_b64.size());
                            static const std::string tbl = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
                            std::vector<int> inv(256, -1);
                            for (int i = 0; i < (int)tbl.size(); ++i) inv[(unsigned char)tbl[i]] = i;
                            int val = 0, valb = -8;
                            for (unsigned char c : image_b64) {
                                if (inv[c] == -1) {
                                    if (c == '=') break;
                                    continue;
                                }
                                val = (val << 6) + inv[c];
                                valb += 6;
                                if (valb >= 0) {
                                    bytes.push_back((unsigned char)((val >> valb) & 0xFF));
                                    valb -= 8;
                                }
                            }
                            if (!bytes.empty()) {
                                std::cout << "WS: image bytes ready, size=" << bytes.size() << std::endl;
                                chat_control.create_session(chat_control.get_peer(to_ip));
                                std::cout << "WS: sending image to " << to_ip << std::endl;
                                chat.send_image(to_ip, bytes);
                                std::cout << "WS: send_image completed" << std::endl;
                            }
                        }
                    } else if (type == "stop_scan") {
                        scanning_requested.store(false);
                    } else if (type == "set_name") {
                        if (obj.contains("name") && obj["name"].is_string()) {
                    g_local_name = boost::json::value_to<std::string>(obj["name"]);
                            save_laptop_name(g_local_name); // Persist name to file
                        }
                    } else if (type == "logout") {
                        chat_control.clear_all();
                    }
                } catch (const std::exception& e) {
                    (void)e;
                }
            }
        }
    } catch (...) {}
}

// WebSocket Server Implementation
void handle_websocket_connection(boost::asio::ip::tcp::socket socket, ChatControl& chat_control, Chat& chat, const std::string& sec_ws_key) {
    try {
        // Calculate Accept Key
        std::string magic_guid = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11";
        std::string sha1_result = Crypto::sha1(sec_ws_key + magic_guid);
        std::vector<unsigned char> sha1_vec(sha1_result.begin(), sha1_result.end());
        std::string accept_key = Crypto::base64_encode(sha1_vec);

        // Send WebSocket handshake response
        std::string response = "HTTP/1.1 101 Switching Protocols\r\n";
        response += "Upgrade: websocket\r\n";
        response += "Connection: Upgrade\r\n";
        response += "Sec-WebSocket-Accept: " + accept_key + "\r\n\r\n";
        boost::asio::write(socket, boost::asio::buffer(response));

        // Send initial local info to UI
        {
            boost::json::object info;
            info["type"] = "info";
            info["ip"] = detect_local_ip();
            info["name"] = g_local_name;
            std::string message = boost::json::serialize(info);
            std::string frame = "\x81";
            if (message.length() <= 125) {
                frame += (char)message.length();
            } else if (message.length() <= 65535) {
                frame += (char)126;
                frame += (char)((message.length() >> 8) & 0xFF);
                frame += (char)(message.length() & 0xFF);
            } else {
                frame += (char)127;
                for (int i = 7; i >= 0; --i) {
                    frame += (char)((message.length() >> (i * 8)) & 0xFF);
                }
            }
            frame += message;
            boost::asio::write(socket, boost::asio::buffer(frame));
        }

        // Start Reader Thread
        // Note: Reader thread is detached as it runs until the WebSocket connection closes
        // This is standard practice for connection handler threads in server applications
        std::thread reader_thread(websocket_read_loop, std::ref(socket), std::ref(chat_control), std::ref(chat));
        reader_thread.detach();

        int tick = 0;

        // Send peer table updates and pending messages
        while (true) {
            // 1. Send Pending Messages
            std::vector<std::string> msgs = chat_control.pop_ui_messages();
            for (const auto& message : msgs) {
                 std::string frame = "\x81";
                if (message.length() <= 125) {
                    frame += (char)message.length();
                } else if (message.length() <= 65535) {
                    frame += (char)126;
                    frame += (char)((message.length() >> 8) & 0xFF);
                    frame += (char)(message.length() & 0xFF);
                } else {
                    frame += (char)127;
                    for (int i = 7; i >= 0; --i) {
                        frame += (char)((message.length() >> (i * 8)) & 0xFF);
                    }
                }
                frame += message;
                boost::asio::write(socket, boost::asio::buffer(frame));
            }

            // 2. Send peer table updates every 5 seconds (50 * 100ms)
            if (tick % 50 == 0) {
                // Get peer table
                std::vector<PeerInfo> peers = chat_control.list_peers();
                
                // Build JSON
                boost::json::array peers_arr;
                for (const auto& peer : peers) {
                    boost::json::object peer_obj;
                    peer_obj["ip"] = peer.ip;
                    peer_obj["name"] = peer.dplsec_name;
                    peer_obj["os"] = peer.os_guess;
                    peers_arr.push_back(peer_obj);
                }
                
                boost::json::object root;
                root["type"] = "peers";
                root["data"] = peers_arr;
                
                std::string message = boost::json::serialize(root);

                // Send WebSocket frame (simple text frame)
                std::string frame = "\x81";
                
                // Handle payload length
                if (message.length() <= 125) {
                    frame += (char)message.length();
                } else if (message.length() <= 65535) {
                    frame += (char)126;
                    frame += (char)((message.length() >> 8) & 0xFF);
                    frame += (char)(message.length() & 0xFF);
                } else {
                    // Not supporting > 64KB for now for simplicity
                    frame += (char)127;
                    for (int i = 7; i >= 0; --i) {
                        frame += (char)((message.length() >> (i * 8)) & 0xFF);
                    }
                }
                
                frame += message;
                boost::asio::write(socket, boost::asio::buffer(frame));
            }

            tick++;
            std::this_thread::sleep_for(std::chrono::milliseconds(100));
        }
    } catch (const std::exception& e) {
        (void)e;
    }
}

void start_server(unsigned short port, ChatControl& chat_control, Chat& chat) {
    try {
        boost::asio::io_context io_context;
        tcp::acceptor acceptor(io_context);
        acceptor.open(tcp::v4());
        acceptor.set_option(boost::asio::ip::tcp::acceptor::reuse_address(true));
        acceptor.bind(tcp::endpoint(tcp::v4(), port));
        acceptor.listen();

        while (true) {
            try {
                tcp::socket socket(io_context);
                boost::system::error_code ec_accept;
                acceptor.accept(socket, ec_accept);
                if (ec_accept) continue;
                boost::asio::streambuf buffer;
                boost::system::error_code ec_read;
                boost::asio::read_until(socket, buffer, "\r\n\r\n", ec_read);
                if (ec_read && ec_read != boost::asio::error::eof) { socket.close(); continue; }
                std::string request;
                {
                    std::istream request_stream(&buffer);
                    std::ostringstream oss;
                    oss << request_stream.rdbuf();
                    request = oss.str();
                }
                std::string upgrade = get_header_value(request, "Upgrade");
                if (upgrade == "websocket") {
                    std::string sec_ws_key = get_header_value(request, "Sec-WebSocket-Key");
                    std::thread(handle_websocket_connection, std::move(socket), std::ref(chat_control), std::ref(chat), sec_ws_key).detach();
                } else {
                    handle_http_request(socket, request);
                    socket.close();
                }
            } catch (...) {
            }
        }
    } catch (const std::exception& e) {
        (void)e;
    }
}


// TCP Chat Server Implementation
void handle_chat_connection(boost::asio::ip::tcp::socket socket, ChatControl& chat_control, Chat& chat) {
    try {
        std::cout << "TCP chat connection from " << socket.remote_endpoint().address().to_string() << std::endl;
        boost::system::error_code ec_av;
        std::size_t avail = socket.available(ec_av);
        if (ec_av) {
            std::cout << "TCP chat socket check failed: " << ec_av.message() << std::endl;
            socket.close();
            return;
        }
        if (avail == 0) {
            std::cout << "TCP chat probe connection with no data, closing" << std::endl;
            socket.close();
            return;
        }
        std::string message = chat.receive_message_from_socket(socket);
        
        if (!message.empty()) {
            
            std::string sender_ip = socket.remote_endpoint().address().to_string();
            bool looks_binary = false;
            for (unsigned char c : message) {
                if ((c == 0) || (c > 126 && c < 160)) { looks_binary = true; break; }
            }
            if (!looks_binary && !message.empty()) {
                std::string safe_msg;
                for (char c : message) {
                    if (c == '"') safe_msg += "\\\"";
                    else if (c == '\\') safe_msg += "\\\\";
                    else if (c == '\n') safe_msg += "\\n";
                    else if (c == '\r') safe_msg += "\\r";
                    else if (c == '\t') safe_msg += "\\t";
                    else safe_msg += c;
                }
                std::ostringstream oss;
                oss << "{\"type\":\"message\",\"from\":\"" << sender_ip << "\",\"content\":\"" << safe_msg << "\"}";
                chat_control.add_ui_message(oss.str());
            } else {
                std::vector<unsigned char> data(message.begin(), message.end());
                std::string b64 = Crypto::base64_encode(data);
                std::ostringstream oss;
                oss << "{\"type\":\"image\",\"from\":\"" << sender_ip << "\",\"data\":\"" << b64 << "\"}";
                chat_control.add_ui_message(oss.str());
            }
            
        } else {
            (void)socket;
        }

        std::string ack = "Message received";
        boost::asio::write(socket, boost::asio::buffer(ack));

        socket.close();
    } catch (const std::exception& e) {
        (void)e;
    }
}

void start_tcp_chat_server(unsigned short port, ChatControl& chat_control, Chat& chat) {
    try {
        boost::asio::io_context io_context;
        tcp::acceptor acceptor(io_context);
        acceptor.open(tcp::v4());
        acceptor.set_option(boost::asio::ip::tcp::acceptor::reuse_address(true));
        acceptor.bind(tcp::endpoint(tcp::v4(), port));
        acceptor.listen();

        while (true) {
            try {
                tcp::socket socket(io_context);
                boost::system::error_code ec_accept;
                acceptor.accept(socket, ec_accept);
                if (ec_accept) continue;
                std::thread(handle_chat_connection, std::move(socket), std::ref(chat_control), std::ref(chat)).detach();
            } catch (...) {
            }
        }
    } catch (const std::exception& e) {
        (void)e;
    }
}

// Local IP Detection
std::string detect_local_ip() {
    if (!g_selected_ip.empty()) {
        return g_selected_ip;
    }
    select_ip_interactive();
    if (!g_selected_ip.empty()) {
        return g_selected_ip;
    }
    return fallback_ip_from_user();
}

static bool is_valid_ipv4(const std::string& ip) {
    int parts = 0;
    size_t start = 0;
    while (start < ip.size()) {
        size_t dot = ip.find('.', start);
        std::string seg = ip.substr(start, dot == std::string::npos ? std::string::npos : dot - start);
        if (seg.empty() || seg.size() > 3) return false;
        int val = 0;
        for (char c : seg) {
            if (c < '0' || c > '9') return false;
            val = val * 10 + (c - '0');
            if (val > 255) return false;
        }
        parts++;
        if (dot == std::string::npos) break;
        start = dot + 1;
    }
    return parts == 4;
}

static std::string trim_copy(const std::string& s) {
    size_t a = s.find_first_not_of(" \t\r\n");
    if (a == std::string::npos) return "";
    size_t b = s.find_last_not_of(" \t\r\n");
    return s.substr(a, b - a + 1);
}

static bool can_bind_local_ip(const std::string& ip) {
    try {
        boost::asio::io_context io;
        boost::asio::ip::tcp::acceptor acc(io);
        boost::asio::ip::address addr = boost::asio::ip::make_address(ip);
        acc.open(boost::asio::ip::tcp::v4());
        acc.set_option(boost::asio::ip::tcp::acceptor::reuse_address(true));
        acc.bind(boost::asio::ip::tcp::endpoint(addr, 0));
        return true;
    } catch (...) {
        return false;
    }
}

static bool interface_has_ip(const std::string& iface, const std::string& ip) {
#ifdef _WIN32
    HMODULE h = LoadLibraryA("iphlpapi.dll");
    if (!h) return false;
    typedef ULONG (WINAPI *GetAdaptersAddresses_Fn)(ULONG, ULONG, PVOID, PIP_ADAPTER_ADDRESSES, PULONG);
    auto fn = reinterpret_cast<GetAdaptersAddresses_Fn>(GetProcAddress(h, "GetAdaptersAddresses"));
    if (!fn) { FreeLibrary(h); return false; }
    ULONG flags = 0;
    ULONG family = AF_UNSPEC;
    ULONG size = 0;
    ULONG r = fn(family, flags, nullptr, nullptr, &size);
    if (r != ERROR_BUFFER_OVERFLOW || size == 0) { FreeLibrary(h); return false; }
    std::vector<unsigned char> buf(size);
    PIP_ADAPTER_ADDRESSES addrs = reinterpret_cast<PIP_ADAPTER_ADDRESSES>(buf.data());
    r = fn(family, flags, nullptr, addrs, &size);
    if (r != NO_ERROR) { FreeLibrary(h); return false; }
    int wlen = MultiByteToWideChar(CP_UTF8, 0, iface.c_str(), -1, nullptr, 0);
    std::wstring wiface;
    if (wlen > 0) {
        wiface.resize(wlen - 1);
        MultiByteToWideChar(CP_UTF8, 0, iface.c_str(), -1, &wiface[0], wlen);
    }
    bool ok = false;
    for (auto a = addrs; a; a = a->Next) {
        if (!wiface.empty()) {
            std::wstring fname = a->FriendlyName ? a->FriendlyName : L"";
#if defined(_MSC_VER)
            if (_wcsicmp(fname.c_str(), wiface.c_str()) != 0) continue;
#else
            std::wstring lf = fname, li = wiface;
            std::transform(lf.begin(), lf.end(), lf.begin(), ::towlower);
            std::transform(li.begin(), li.end(), li.begin(), ::towlower);
            if (lf != li) continue;
#endif
        }
        for (auto u = a->FirstUnicastAddress; u; u = u->Next) {
            if (!u->Address.lpSockaddr) continue;
            if (u->Address.lpSockaddr->sa_family == AF_INET) {
                auto sa = reinterpret_cast<const sockaddr_in*>(u->Address.lpSockaddr);
                std::string sip = inet_ntoa(sa->sin_addr);
                if (sip == ip) { ok = true; break; }
            }
        }
        if (ok) break;
    }
    FreeLibrary(h);
    return ok && can_bind_local_ip(ip);
#else
    struct ifaddrs* ifaddr = nullptr;
    if (getifaddrs(&ifaddr) != 0 || !ifaddr) return false;
    bool ok = false;
    for (struct ifaddrs* ifa = ifaddr; ifa; ifa = ifa->ifa_next) {
        if (!ifa->ifa_addr) continue;
        if (iface != ifa->ifa_name) continue;
        if (ifa->ifa_addr->sa_family == AF_INET) {
            char buf[INET_ADDRSTRLEN];
            const sockaddr_in* sa = reinterpret_cast<const sockaddr_in*>(ifa->ifa_addr);
            if (inet_ntop(AF_INET, &sa->sin_addr, buf, sizeof(buf))) {
                if (ip == buf) { ok = true; break; }
            }
        }
    }
    freeifaddrs(ifaddr);
    return ok && can_bind_local_ip(ip);
#endif
}

std::string fallback_ip_from_user() {
    std::cout << "Can't find valid IP. Enter interface:" << std::endl;
    while (true) {
        std::string iface;
        std::string ip;
        std::cout << "Interface: ";
        std::getline(std::cin, iface);
        iface = trim_copy(iface);
        std::cout << "IP: ";
        std::getline(std::cin, ip);
        ip = trim_copy(ip);
        if (!is_valid_ipv4(ip)) {
            std::cout << "Invalid IP. Retry." << std::endl;
            continue;
        }
        if (interface_has_ip(iface, ip)) {
            g_selected_ip = ip;
            return g_selected_ip;
        }
        std::cout << "Invalid interface/IP. Retry." << std::endl;
    }
}

std::vector<std::pair<std::string, std::string>> list_ipv4_addrs() {
    std::vector<std::pair<std::string, std::string>> out;
#ifdef _WIN32
    HMODULE h = LoadLibraryA("iphlpapi.dll");
    if (!h) return out;
    typedef ULONG (WINAPI *GetAdaptersAddresses_Fn)(ULONG, ULONG, PVOID, PIP_ADAPTER_ADDRESSES, PULONG);
    auto fn = reinterpret_cast<GetAdaptersAddresses_Fn>(GetProcAddress(h, "GetAdaptersAddresses"));
    if (!fn) { FreeLibrary(h); return out; }
    ULONG flags = 0;
    ULONG family = AF_UNSPEC;
    ULONG size = 0;
    ULONG r = fn(family, flags, nullptr, nullptr, &size);
    if (r != ERROR_BUFFER_OVERFLOW || size == 0) { FreeLibrary(h); return out; }
    std::vector<unsigned char> buf(size);
    PIP_ADAPTER_ADDRESSES addrs = reinterpret_cast<PIP_ADAPTER_ADDRESSES>(buf.data());
    r = fn(family, flags, nullptr, addrs, &size);
    if (r != NO_ERROR) { FreeLibrary(h); return out; }
    for (auto a = addrs; a; a = a->Next) {
        std::wstring wname = a->FriendlyName ? a->FriendlyName : L"";
        int len = WideCharToMultiByte(CP_UTF8, 0, wname.c_str(), -1, nullptr, 0, nullptr, nullptr);
        std::string name;
        if (len > 0) { name.resize(len - 1); WideCharToMultiByte(CP_UTF8, 0, wname.c_str(), -1, &name[0], len, nullptr, nullptr); }
        for (auto u = a->FirstUnicastAddress; u; u = u->Next) {
            if (!u->Address.lpSockaddr) continue;
            if (u->Address.lpSockaddr->sa_family == AF_INET) {
                auto sa = reinterpret_cast<const sockaddr_in*>(u->Address.lpSockaddr);
                std::string sip = inet_ntoa(sa->sin_addr);
                if (!sip.empty() && sip != "127.0.0.1") {
                    out.emplace_back(name.empty() ? "Unknown" : name, sip);
                }
            }
        }
    }
    FreeLibrary(h);
#else
    struct ifaddrs* ifaddr = nullptr;
    if (getifaddrs(&ifaddr) != 0 || !ifaddr) return out;
    for (struct ifaddrs* ifa = ifaddr; ifa; ifa = ifa->ifa_next) {
        if (!ifa->ifa_addr) continue;
        if (ifa->ifa_addr->sa_family == AF_INET) {
            char buf[INET_ADDRSTRLEN];
            const sockaddr_in* sa = reinterpret_cast<const sockaddr_in*>(ifa->ifa_addr);
            if (inet_ntop(AF_INET, &sa->sin_addr, buf, sizeof(buf))) {
                std::string sip = buf;
                if (!sip.empty() && sip != "127.0.0.1") {
                    out.emplace_back(ifa->ifa_name ? ifa->ifa_name : "", sip);
                }
            }
        }
    }
    freeifaddrs(ifaddr);
#endif
    return out;
}

void select_ip_interactive() {
    auto items = list_ipv4_addrs();
    if (items.empty()) return;
    std::cout << "Available IPv4 addresses:" << std::endl;
    for (size_t i = 0; i < items.size(); ++i) {
        std::cout << (i + 1) << ". " << items[i].second << " - " << items[i].first << std::endl;
    }
    while (true) {
        std::cout << "Enter number to bind: ";
        std::string s;
        if (!std::getline(std::cin, s)) break;
        s = trim_copy(s);
        if (s.empty()) continue;
        int idx = 0;
        try { idx = std::stoi(s); } catch (...) { idx = 0; }
        if (idx >= 1 && (size_t)idx <= items.size()) {
            g_selected_ip = items[(size_t)idx - 1].second;
            break;
        }
        std::cout << "Invalid selection." << std::endl;
    }
}

// LAN Scanning
void scan_lan(ChatControl& chat_control) {
    std::string local_ip = detect_local_ip();
    std::string subnet = local_ip.substr(0, local_ip.rfind("."));

    // Fragment scan into 5 sections to avoid flooding
    const int num_sections = 5;
    int range_size = 255 / num_sections;

    chat_control.add_ui_message("{\"type\":\"scan_start\"}");

    for (int section = 0; section < num_sections; ++section) {
        if (!scanning_requested.load()) break;
        int start = 1 + (section * range_size);
        int end = (section == num_sections - 1) ? 255 : start + range_size;

        // Process this section in parallel
        #pragma omp parallel for
        for (int i = start; i < end; ++i) {
            if (!scanning_requested.load()) continue;
            std::string ip_to_scan = subnet + "." + std::to_string(i);
            if (ip_to_scan == local_ip) continue;

            // Push progress to UI
            {
                std::ostringstream pmsg;
                pmsg << "{\"type\":\"scan_progress\",\"ip\":\"" << ip_to_scan << "\"}";
                chat_control.add_ui_message(pmsg.str());
            }

            try {
                boost::asio::io_context io_context;
                tcp::socket socket(io_context);
                tcp::resolver resolver(io_context);
                boost::system::error_code ec;
                // Use a short timeout context if possible, but blocking connect is simpler for OMP
                // To avoid long waits, one might use async_connect with deadline, but keeping it simple for now
                boost::asio::connect(socket, resolver.resolve(ip_to_scan, "5555"), ec);

                if (socket.is_open()) {
                    PeerInfo peer;
                    bool valid = false;
                    try {
                        std::string req = "GET /api/info HTTP/1.1\r\nHost: " + ip_to_scan + "\r\nConnection: close\r\n\r\n";
                        boost::asio::write(socket, boost::asio::buffer(req));
                        boost::asio::streambuf buf;
                        boost::asio::read_until(socket, buf, "\r\n\r\n", ec);
                        try { boost::asio::read(socket, buf, ec); } catch (...) {}
                        
                        // Extract HTTP response body (skip headers)
                        std::ostringstream full_oss;
                        full_oss << &buf;
                        std::string full_response = full_oss.str();
                        
                        // Find the body start (after \r\n\r\n)
                        size_t body_start = full_response.find("\r\n\r\n");
                        std::string body = (body_start != std::string::npos) 
                            ? full_response.substr(body_start + 4) 
                            : "";
                        
                        if (!body.empty()) {
                            try {
                                auto o = boost::json::parse(body).as_object();
                                // Check if service is "DPLSecChat" and get laptop name (NO RSA key exchange)
                                std::string service = o.contains("service") ? boost::json::value_to<std::string>(o.at("service")) : "";
                                if (service == "DPLSecChat") {
                                    peer.ip = ip_to_scan;
                                    peer.dplsec_name = o.contains("name") ? boost::json::value_to<std::string>(o.at("name")) : "Unknown";
                                    peer.os_guess = o.contains("os") ? boost::json::value_to<std::string>(o.at("os")) : "Unknown";
                                    peer.rsa_pub_key = ""; // RSA key will be fetched when Chat button is clicked (via /api/key)
                                    peer.last_seen = time(nullptr);
                                    valid = true;
                                }
                            } catch (...) {}
                        }
                    } catch (...) {}
                    if (valid) {
                        chat_control.add_peer(peer);
                        std::ostringstream fmsg;
                        fmsg << "{\"type\":\"peer_found\",\"ip\":\"" << peer.ip << "\"}";
                        chat_control.add_ui_message(fmsg.str());
                    }
                }
            } catch (const std::exception&) {
                // Connection failed, no peer here
            }
        }
        
        // Brief pause between sections to be gentle on the network
        std::this_thread::sleep_for(std::chrono::milliseconds(500));
    }

    chat_control.add_ui_message("{\"type\":\"scan_complete\"}");
}

// Main function
int main() {
    scanning_requested.store(false);

    Crypto crypto;
    if (!crypto.init_rsa_keys()) {
        return 1;
    }
    g_crypto = &crypto;

    ChatControl chat_control;
    Chat chat(&chat_control, &crypto);

    // Change to executable directory for file serving
#ifdef _WIN32
    char exe_path_buf[MAX_PATH_LEN];
    if (GetModuleFileNameA(nullptr, exe_path_buf, MAX_PATH_LEN) != 0) {
        std::filesystem::path exe_dir = std::filesystem::path(exe_path_buf).parent_path();
        std::filesystem::current_path(exe_dir);
    }
#else
    char exe_path_buf[MAX_PATH_LEN];
    ssize_t len = readlink("/proc/self/exe", exe_path_buf, sizeof(exe_path_buf) - 1);
    if (len != -1) {
        exe_path_buf[len] = '\0';
        std::filesystem::path exe_dir = std::filesystem::path(exe_path_buf).parent_path();
        std::filesystem::current_path(exe_dir);
    }
#endif

    select_ip_interactive();
    std::string local_ip = detect_local_ip();
    g_local_name = load_laptop_name(); // Load persisted name or use default

    // Port configuration: HTTP/WebSocket server and TCP chat server use separate ports
    // HTTP/WebSocket: 5555 (for UI and peer discovery via /api/info)
    // TCP Chat: 5545 (for actual encrypted chat messages)
    const unsigned short http_websocket_port = 5555;
    const unsigned short tcp_chat_port = 5545;

    // Store threads for proper cleanup
    std::vector<std::thread> threads;
    threads.emplace_back(start_server, http_websocket_port, std::ref(chat_control), std::ref(chat));
    threads.emplace_back(start_tcp_chat_server, tcp_chat_port, std::ref(chat_control), std::ref(chat));

    std::cout << "DPLSec Chat running. Local IP: " << local_ip << std::endl;
    std::cout << "HTTP/WebSocket server on port " << http_websocket_port << std::endl;
    std::cout << "TCP Chat server on port " << tcp_chat_port << std::endl;
    std::cout << "Open http://" << local_ip << ":" << http_websocket_port << "/ to start chatting" << std::endl;
    std::cin.get();

    // Join all threads for graceful shutdown
    for (auto& thread : threads) {
        if (thread.joinable()) {
            thread.join();
        }
    }

    return 0;
}
