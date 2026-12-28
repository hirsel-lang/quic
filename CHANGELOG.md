# Changelog

## Unreleased

- Breaking for programs that match exhaustively on `QlogEvent`: added `PacketLost`, `ProbeTimeout`, `CongestionStateUpdated` (with `QlogSpace`, `LossTrigger`, and `CongestionState`), and `StatelessResetReceived` so the packet log records packet losses by rule (packet or time threshold), fired probe timeouts, congestion-window or pacing hold transitions, and verified stateless resets.
- `quic.take_qlog` now retains a closed connection's remaining events after `Closed` (or `quic.close`) for one drain and returns `UnknownConnection` thereafter, across local close, peer close, idle timeout, stateless reset, and transport errors. Closed logs are bounded to `max(1, limits.connections)` entries (oldest dropped first), and endpoints with logging off keep nothing after close.

## 3.0.3

- Added `quic.stream_room` for reading an active sending stream's remaining peer credit without allocation.
- Added `quic.set_tls_suites` for ordered TLS 1.3 cipher-suite selection on future connections.
- A client moves to a server's preferred address only after the server has acknowledged a spare client connection ID. Before, it probed the new address first, and a server without an unused ID could not answer: neqo's dropped the connection. A client with no ID to give stays on the original address.
- `quic.open_path` answers `Path(NoConnectionId)` until the peer has acknowledged a connection ID of ours for the new path, as it already did until the peer had sent one. Try again after more packets arrive.

## 3.0.2

- Stream TX maintains an O(1) `(send_piece_idx, send_piece_off)` cursor advancing with `next`, binary-searches `pieces` for retransmissions, and coalesces small consecutive owned writes into the tail piece.
- `committed` and `stage_closes` advance `stateless` and `closing_owed` in place via cursors and compaction without cloning `Bytes` or O(N) `list.remove`.
- `remove_run` mutates ascending disjoint run lists in place without unconditional heap allocation, and `release_inflight` applies idle hysteresis before shrinking in-flight buffers.
- `waiting_writers` uses an indexed min-heap (`WriterHeap`) and `fin_waiters` uses a power-of-two ring buffer (`FinQueue`).
- `admit` and `send_retry` pass slice views into token and header checks, cloning `dcid` only when admitting a new connection.
- Added laws for `preferred_address` transport parameters and in-process `ACK_ECN` validation/congestion reaction, tightened long-header varint minimality checks in the wire totality law, consolidated `connection_tls_serve_only`, and gated `proofs/` (TLA+ and Lean) in CI.

## 3.0.1

- `wake_writers` reads initial stream credit and packet room without borrowing the whole stream table while a stream's send state is held `mut`.

## 3.0.0

- The writers of `quic.codec` put frames and packet headers only into room the output already has. A writer without enough room answers `Bounds` and leaves the output as it was. Before, it grew the output. `codec.append_varint` still grows it.
- `codec.next_frame` no longer grows the list for ACK ranges. When the list is too small, it answers `RangeRoom(n)` and the reader stays on the frame: reserve room for `n` ranges and read again. `RangeRoom` replaces `NoCapacity`.
- The compiler now checks as `noalloc` the frame and header codec and 132 more functions on the packet, stream, recovery and timer paths.

## 2.0.1

- A full handshake over HTTP/3 allocates 549 blocks on the server, down from 655. Connection ids, reset tokens and numeric transport parameters are written into buffers that are kept or already there.
- The `vendor` store holds path_keys 1.0.1, which the lock has named since 2.0.0. Offline builds of 2.0.0 fail without it.

## 2.0.0

- `codec.AckFields` holds an ACK frame's delay and ECN counts. Its `ranges` list is gone: it was always empty, because `next_frame` puts the ranges in the list its caller passes. `codec.write_ack_ranges` writes ACK frames, and `codec.write_frame` refuses them with `InvalidValue`.
- `quic.read_at_most` appends at most the given number of bytes to a buffer, so a caller can read up to a frame's end without an intermediate list.
- A small stream write reuses the storage of one the peer has acknowledged. Varints are read and written as whole words. With path_keys 1.0.1, opening and sealing a packet allocates nothing.

## 1.10.0

`quic.write_joined` queues a head and a body as one stream write. A frame's head and its payload then take one allocation, and share a packet where they fit.

## 1.9.45

- An endpoint that waits for traffic makes one receive call for each wait. `drive_with_wait` used to probe the socket first, although the receive itself starts with a probe.
- `drive` and `drive_with_wait` follow the same path and differ only in who chooses the wait.
- Working lists that go back empty no longer leave an allocated empty list behind, and the lists of up to 16 ended streams serve the next streams. A small request over HTTP/3 costs about 24 fewer allocations.

## 1.9.44

- A client now lists `psk_dhe_ke` in every ClientHello, also after a HelloRetryRequest, so servers that follow RFC 8446 section 4.2.9 send it a first session ticket. Before, it listed the mode only when it already offered a session, and never got a first one from such a server.
- `quic.set_keep_session_tickets` turns this off for the connections an endpoint opens. `handshake.start_client`, which takes no session, no longer keeps tickets.
- A server sends a ticket only to a client that listed `psk_dhe_ke`.

## 1.9.43

Congestion-control arithmetic, reset token comparison, CertificateVerify content and list searches use the standard library. Results, refusals and accepted signature schemes are unchanged.

## 1.9.42

A finished call returns its request slot in the packet that ends the reply, when that packet has room. Otherwise the next packet carries it, as before. Small replies are no longer followed by a packet that holds only `MAX_STREAMS`, and the peer no longer acknowledges one.

## 1.9.41

Use bitpack 1.1.2, so applications can share its faster bit field reads and its refusal of byte lengths past the input. QUIC behavior is unchanged.

## 1.9.40

This release restores the transport changes from 1.9.38 that were absent in 1.9.39.

- Cubic batches pacing wakes when the sender has less than a full flight to send. Repairs and probes can use the first available pacing credit.
- BBR starts its delivery and probe clocks at the first sampled send.
- A waiting stream gets a turn even when new streams keep opening.
- The path probe grace period starts when the full packet leaves.
