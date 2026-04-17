# Backend Architecture

This document outlines the internal architecture of the DPLSec Chat C++ backend.

## Core Components

The backend is composed of several modular C++ classes, each handling a specific responsibility.

### 1. `App.cpp` (The Coordinator)
*   **Role**: Entry point and central coordinator.
*   **Responsibilities**:
    *   **Startup IP Selection**: Lists all IPv4 addresses and prompts user to select one; used for UI URL and subnet discovery.
    *   **HTTP Server**: Listens on Port 5555 (IPv4-only, reuse-address). Serves HTML files and handles `/api/info` discovery requests.
    *   **WebSocket Server**: Upgrades HTTP connections on Port 5555 to WebSockets for UI communication.
    *   **LAN Scanning**: Implements the `scan_lan` function using OpenMP for parallel execution. It probes Port 5555 across the selected IP’s subnet.
    *   **Thread Management**: Spawns and manages server threads and background tasks with robust per-connection error isolation.

### 2. `ChatControl` (`chat_control.cpp/h`)
*   **Role**: State Manager.
*   **Responsibilities**:
    *   **Peer Table**: Maintains a thread-safe list of discovered peers (`PeerInfo` structs).
    *   **Session Management**: Manages active `ChatSession` objects.
    *   **UI Message Queue**: Buffers messages destined for the frontend until the WebSocket thread picks them up.
    *   **Concurrency**: Uses `std::mutex` to ensure thread safety across the HTTP, WebSocket, and Chat threads.

### 3. `Chat` (`chat.cpp/h`)
*   **Role**: Secure Communication Protocol Implementation.
*   **Responsibilities**:
    *   **Fragmentation**: Breaks large messages into 32KB chunks.
    *   **Encryption**:
        *   Uses `Crypto` class to encrypt chunks with AES-256-GCM.
        *   Encrypts the session AES key with the peer's RSA Public Key.
    *   **Transmission**: Handles the low-level TCP socket operations on **Port 5545** (IPv4-only, reuse-address).
    *   **Reassembly**: Receives encrypted chunks, validates authentication tags, decrypts, and reassembles the original message.

### 4. `Crypto` (`crypto.cpp/h`)
*   **Role**: Cryptographic Primitive Wrapper.
*   **Library**: OpenSSL 3.0+.
*   **Responsibilities**:
    *   **RSA**: Generates 2048-bit key pairs. Handles `RSA_PKCS1_OAEP_PADDING` encryption/decryption.
    *   **AES-GCM**: Provides `aes_gcm_encrypt` and `aes_gcm_decrypt` functions. Handles IV generation and Tag verification.
    *   **Utilities**: SHA1 hashing (for WebSocket handshake), Base64 encoding.

---

## Threading Model

The application uses a multi-threaded architecture to ensure responsiveness.

1.  **Main Thread**: Initializes components, keys, and spawns the server threads. Waits for shutdown signal.
2.  **HTTP/WebSocket Server Thread**:
    *   Accepts connections on Port 5555 with IPv4-only binding.
    *   Spawns detached threads for each WebSocket connection (`handle_websocket_connection`).
    *   Uses robust accept/read loop; per-connection errors do not terminate the server thread.
3.  **TCP Chat Server Thread**:
    *   Accepts encrypted connections on Port 5545 with IPv4-only binding.
    *   Spawns detached threads for each incoming message/file transfer (`handle_chat_connection`).
    *   Uses robust accept loop; per-connection errors are isolated.
4.  **Background Threads**:
    *   **LAN Scanner**: A detached thread spawned when the user clicks "Search". Uses OpenMP internally for further parallelism.

---

## Data Flow: Sending a Message

1.  **UI**: User types message -> WebSocket JSON `{"type":"send", ...}` -> `App.cpp`.
2.  **App**: Ensures peer RSA key is available (fetches via `/api/key` if missing), then calls `chat.send_message()`.
3.  **Chat**:
    *   Checks if a secure session exists. If not, generates a new AES Session Key.
    *   Fragments message.
    *   Encrypts chunks (Parallelized with OpenMP).
    *   Connects to Peer IP on Port 5545.
    *   Sends: `[Count] [Chunk1]...[ChunkN] [IV] [Encrypted_Session_Key]`.
4.  **Peer**:
    *   Accepts connection on Port 5545.
    *   Receives data.
    *   Decrypts Session Key using Private RSA Key.
    *   Decrypts chunks using Session Key + IV.
    *   Reassembles message.
    *   Puts message into `ChatControl` UI Queue.
5.  **Peer UI**: WebSocket thread polls queue -> Sends JSON to Frontend -> Message appears.

---

## Data Flow: Sending an Image

1.  **UI**: User attaches image -> WebSocket JSON `{"type":"send_image", ...}` -> `App.cpp`.
2.  **App**: Decodes Base64 to bytes, ensures RSA key is available, creates/updates session, calls `chat.send_image()`.
3.  **Chat**: Chunks and encrypts bytes, connects to Peer IP on 5545, sends encrypted payload.
4.  **Peer**: Receives, decrypts, reassembles, enqueues for UI.
5.  **Peer UI**: Receives `type:"image"` with Base64 payload and renders.

---

## Platform Independence
The code uses standard C++17 and conditional compilation (`#ifdef _WIN32`) to handle OS differences (File paths, Socket headers, System APIs) while keeping the core logic identical. Network binding prefers IPv4-only to avoid dual-stack inconsistencies across environments and VMs.
