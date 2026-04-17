# Frontend and Connection to Backend

This document details the frontend architecture of DPLSec Chat and how it communicates with the C++ backend.

## Overview
The frontend is a web-based user interface built with standard HTML, CSS, and Vanilla JavaScript. It runs in the user's default web browser and communicates with the local C++ application via HTTP and WebSockets.

**Key Files:**
*   `Main.html`: The dashboard. Handles user identity, peer discovery, and displaying the list of available peers.
*   `Chat.html`: The actual chat interface (loaded when a user starts a session).

---

## Communication Protocols

The application uses two ports for different purposes, but the Frontend primarily interacts with the **HTTP/WebSocket Server** on **Port 5555**.

### 1. HTTP Endpoints
Standard HTTP requests are used for serving the UI files and for peer-to-peer discovery.

| Endpoint | Method | Description |
| :--- | :--- | :--- |
| `/` or `/Main.html` | GET | Serves the main dashboard UI. |
| `/Chat.html` | GET | Serves the chat window UI. |
| `/api/info` | GET | **Local**: Returns local laptop info (IP, Name). <br> **Remote**: Used by other peers to discover this node's details. |
| `/api/key` | GET | **Remote**: Returns this node's RSA Public Key. Fetched by a peer before starting an encrypted session. |

### 2. WebSocket Protocol
**URL:** `ws://<host>:5555` (same host serving Main.html/Chat.html)

The WebSocket connection provides a real-time, bidirectional link between the UI and the C++ backend.

#### Messages: Backend -> Frontend (UI Updates)
The backend sends JSON messages to update the UI state.

*   **`type: "info"`**
    *   Sent on connection.
    *   Payload: `ip`, `name`.
    *   *Usage:* Populates the "My Info" section.

*   **`type: "peers"`**
    *   Sent periodically (every ~5 seconds).
    *   Payload: Array of peer objects (`ip`, `name`, `os`).
    *   *Usage:* Refreshes the "Discovered Peers" table.

*   **`type: "scan_progress"`**
    *   Sent during a LAN scan.
    *   Payload: `ip` (the IP currently being checked).
    *   *Usage:* Shows a live "Scanning [IP]..." animation in the scanning modal.

*   **`type: "peer_found"`**
    *   Sent when a valid DPLSecChat peer is discovered.
    *   Payload: `ip`.
    *   *Usage:* Highlights success in the scanning modal.

*   **`type: "scan_complete"`**
    *   Sent when the LAN scan finishes.
    *   *Usage:* Updates the "Stop Scan" button to "Close".

*   **`type: "message"`**
    *   Sent when a new chat message arrives.
    *   Payload: `from` (IP), `content`.
    *   *Usage:* Displays the message in the chat window.
*   **`type: "image"`**
    *   Sent when a new image arrives.
    *   Payload: `from` (IP), `data` (Base64-encoded bytes).
    *   *Usage:* Renders the image in the chat window.

#### Messages: Frontend -> Backend (Commands)
The UI sends JSON commands to control the application.

*   **`type: "start_scan"`**
    *   *Action:* Triggers the `scan_lan` background thread in C++.
    *   *Usage:* "Search for peers" button.

*   **`type: "stop_scan"`**
    *   *Action:* Sets an atomic flag to stop the scanning loops.
    *   *Usage:* "Stop Scan" button.

*   **`type: "set_name"`**
    *   Payload: `name` (string).
    *   *Action:* Updates the local user's display name and persists it to `laptop_name.txt`.
    *   *Usage:* Editing the name in the "My Info" section.

*   **`type: "send"`**
    *   Payload: `to` (Target IP), `message` (Content).
    *   *Action:* Initiates encryption and TCP transmission of the message to the target peer.
    *   *Usage:* Sending a message in the chat window.
*   **`type: "send_image"`**
    *   Payload: `to` (Target IP), `image` (Base64).
    *   *Action:* Decodes Base64 to bytes, encrypts, and transmits over TCP 5545.
    *   *Usage:* Attach/send images in the chat window.

*   **`type: "logout"`**
    *   *Action:* Clears the in-memory peer table and active sessions.
    *   *Usage:* "Log Out" button.

---

## Security Note
The WebSocket connection is on the same host serving the UI and acts as a bridge to the C++ core. Actual network traffic between computers (Chat) is handled by a separate, encrypted TCP connection (Port 5545), not the WebSocket.

---

## Startup IP Selection
On startup, the application lists all available IPv4 addresses and prompts the user to select one. The selected IP is used for:
* Displayed URL and local info (`/api/info`).
* Subnet calculation for peer discovery.
Servers bind to IPv4 any-address to remain reachable on 127.0.0.1 and all NICs.
