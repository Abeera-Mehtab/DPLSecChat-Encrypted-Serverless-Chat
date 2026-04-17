# Parallel and Distributed Computing Concepts

This document explains how DPLSec Chat uses threads, OpenMP, and distributed coordination across peers on a LAN.

## Threading Overview
- Main thread initializes crypto, state, and starts servers.
- HTTP/WebSocket server thread accepts on 5555 and spawns a detached handler for each WebSocket connection.
- TCP chat server thread accepts on 5545 and spawns a detached handler for each incoming chat/image transfer.
- LAN scan runs as a detached background thread when requested from the UI.
- Per-connection errors are isolated; server threads use robust accept/read loops and continue running.

## OpenMP Usage
- LAN scanning splits the /24 subnet into sections and uses `#pragma omp parallel for` to probe IPs concurrently.
- Parallelism focuses on I/O-bound tasks (connect+HTTP GET) with minimal shared state.
- Chunk encryption/decryption is structured for parallel processing when appropriate.

## Concurrency Coordination
- Atomic flag `scanning_requested` controls scan lifecycle across threads.
- ChatControl uses mutexes to protect the peer table, session map, and UI message queue accessed by multiple threads.
- Detached handler threads push UI updates; WebSocket loop periodically drains and sends them to the frontend.

## Network Binding Model
- Servers bind IPv4-only with reuse-address to remain stable across VMs and multi-NIC machines.
- On startup, the app lists IPv4 addresses and prompts selection; the chosen IP is used for displaying URLs and subnet calculation for discovery.
- Servers bind to 0.0.0.0 so they remain reachable via the selected IP and localhost simultaneously.

## Distributed Coordination Across Peers
- Discovery: peers respond to `/api/info` on 5555 with `ip`, `name`, `os`, `service`.
- Key Exchange: `/api/key` provides RSA public key; fetched on demand before starting encrypted sessions.
- Messaging: encrypted TCP channel on 5545 carries messages and images; WebSocket is strictly local UI control/updates.
- Peer table consistency: eventual consistency via periodic UI updates; session creation occurs lazily on first message/image send.

## Stability and Backpressure
- Accept/read loops guard against malformed requests and dropped connections without terminating the server.
- TCP chat server ignores probe connections that have no payload to avoid false error logs.
- UI message queue batching (100ms tick) avoids spamming the socket while keeping latency low.

## Performance Notes
- OpenMP parallel scanning reduces end-to-end discovery time while balancing network load by scanning in sections.
- Encryption and I/O are separated to leverage CPU work while sockets block, improving throughput on multi-core machines.
