# QUIC for Hirsel

`hirsel.ai/quic` implements QUIC v1 (RFC 9000), including TLS 1.3 packet protection
(RFC 9001) and loss recovery (RFC 9002). Version 3.0.2 requires Hirsel 0.6.0.

The `vendor` store contains the locked bitpack, multipath and path_keys packages.
Use `--frozen --package-store vendor` to build offline.

Create a client or server endpoint with `quic.endpoint`. Applications open
connections and streams through the endpoint and consume its events. Use
`quic.drive` to run a UDP socket against the endpoint, or integrate your own
event loop with `quic.receive_datagram`, `quic.poll`, and `quic.committed`.
Connection and endpoint settings control stream credit, flow control, and
datagram buffering. Set `FlowPolicy.congestion_controller` to
`Controller.Bbr2` to select BBRv2.

On `Connected`, use `quic.max_datagram_payload` to read the application datagram
limit. `DatagramRoomChanged` reports changes to that limit as the path MTU changes.
Subtract any carrier framing from the reported room. If larger packets repeatedly
fail while smaller packets are acknowledged on the same path, QUIC drops to the
1,200-byte UDP base and probes again. The first 1-RTT PTO packet fits the base even
when the send queue holds larger datagrams.

CertificateVerify supports Ed25519, ECDSA P-256, and RSA-PSS with SHA-256
and an RSA encryption key. Local identities sign with Ed25519 or P-256.

Pass `Pins(pins)`, `Roots(name)` or `RootsAndPins(name, pins)` to `quic.connect`.
A name refers to trust roots the endpoint holds. Parse DER anchors once with
`quic.handshake.trust_roots(clock, certificates)` and install them with
`quic.set_trust_roots(mut endpoint, name, Some(roots))`. Every connection shares them.
`trust_roots` reads UTC once, and each check adds the time that has passed on the
endpoint's `now`, so take `now` from the same clock. Build and install the roots again
after the system's UTC time is corrected. Root verification checks the supplied
server name against DNS or IP subjectAltNames. A pin covers the leaf DER
(`Cert`) or SubjectPublicKeyInfo (`Spki`). The combined policy requires both.
Set `TransportConfig.client_trust` to `Some(trust)` for a client certificate
with the selected proof. `None` permits anonymous clients. `Some(Pins([]))`
requires a certificate and admits nobody until the roster has pins. `Some(Roots(name))`
admits nobody until roots are installed under that name. `quic.set_trust_roots` and
`quic.set_client_trust` also decide handshakes already under way. Authorize the
authenticated client separately.

List the protocols in `TransportConfig.alpn`. The server chooses in listener
profile order, then name order within that profile. Use `quic.selected_alpn`
before processing early streams, or the name in `Connected` for 1-RTT.
`quic.handshake.session_alpn` identifies the protocol for a ticket. A change
in selection prevents resumption and early delivery. Root-based sessions
recheck the saved chain against the roots, time and name of the new dial before offering a PSK.

For mutual Ed25519 raw public key authentication use `quic.listen_raw` and
`quic.connect_raw`. The client supplies the expected server key. On the server,
authorize the authenticated `quic.peer_raw_key` before delivering application data.
These calls require BridgeHybrid1. To provision a specific group, pass a final
`handshake.TlsPolicy` to `quic.listen_raw_with_policy` and
`quic.connect_raw_with_policy`. Choose BridgeHybrid1 (X25519MLKEM768) or
BridgeMlKem1024 (MLKEM1024) with `public_classical: false`. Both sides must
agree. Raw routes require TLS 1.3 AES-256-GCM/SHA-384 and never use tickets
or early data. Read the negotiated group and ALPN with `quic.peer_evidence`.

Call `quic.set_multipath` before connecting on both endpoints. After negotiation
the dialer can use `quic.open_path` to validate a new address. Wait for
`quic.paths` to report it validated before calling `quic.select_route`.
Streams stay open across route changes. Use `quic.close_path` to retire a path.
Close a path as soon as its local address is gone. Path 0 closes like any other
once another path has validated. A path answers when the peer acknowledges a datagram
as large as the ones waiting there, up to the 1,200 bytes every QUIC path must carry, so
a path that passes only short packets counts as silent. When the route leaves this end
unanswered for three probe timeouts and at least three seconds, QUIC asks every path with
a full-size PING. If another answers and the route stays silent for three more, the data
goes over the one that answered, and returns once the route answers. After 15 seconds, or
three probe timeouts if those are longer, QUIC asks again and abandons the silent path
once another answers. Path 0 is given up like this only if it fell silent as the route.
Unacknowledged data moves to an open path.
`quic.unacknowledged` tells a route that owes nothing from one that has stalled.
`quic.send_room` reports unused send memory, `quic.stream_held` how much of that budget one
stream is using, and `quic.stream_room` reports that stream's remaining peer credit. It returns
`Some(0)` only for an active sending stream stopped by its own limit. Unknown, receive-only,
finished and reset streams return `None`. The peer's connection credit limits what is sent,
not what is queued. To limit drain time, stream writers normally stop at one
initial connection window, with room for at least four driver batches within
`send_bytes`. One shared backing can exceed that target in an empty queue. A short
write requests a `Writable` event when room returns.
`quic.write_joined` queues a frame's head and its payload as one write.
Once the last request byte is read, the packet with the reply FIN also returns the
peer's bidirectional slot, or the next packet does if that one is full. A handler can
delay this with `hold_bidi_credit` before completion and `release_bidi_credit` when
done. Until acknowledgement, each early return reserves 1 KiB of ungranted `send_bytes` for stream metadata,
including for an empty reply. Without that room, the slot waits for retirement.
At most `max_streams_bidi` peer-initiated replies can have FIN outstanding.
Keep-alive PINGs are optional and configured with `quic.set_keep_alive`.
Each validated path gets its own. Set an ordered TLS 1.3 suite list with
`quic.set_tls_suites` for connections opened or accepted from then on. The server's list
chooses among the client's offered suites, following RFC 8446 section 4.1.3. An empty,
duplicate or policy-incompatible list is refused before a handshake. The default keeps the
existing order and wire bytes. A list can narrow a policy's suites, and it cannot disable
peer verification or authorize a post-quantum profile's SHA-256 suite.

Avoid 16 MiB flow-control and send-buffer limits (`initial_max_data`,
`initial_max_stream_data`, and `send_bytes`) on TCP-relayed paths with packet
loss. Because TCP hides loss behind retransmission delay, a large connection
window lets bulk traffic build multi-second queues in the relay until RPCs time
out and relay sessions drop. Over a 150 ms relayed path with 0.1% loss across
three mixed bulk-and-RPC workloads (36 pairs, 99,000 calls per limit), 16 MiB
limits lost 6 of 36 sessions and failed 28.4% of calls (10 of 36 and 43.3% in
an earlier run). Smaller limits — 4 MiB connection receive window, 1 MiB stream
window, and 1 MiB `send_bytes` — lost 0 of 36 sessions and failed 0.77% of
calls (1.5% in the earlier run). Use those smaller limits when traffic may
traverse a relay with loss.

For future connections, `quic.set_nat_traversal(mut e, max_remote_addresses,
pending_frames)` offers the n0 address limit. Zero addresses disables the offer.
Enable multipath separately. Read `quic.negotiated_extensions(e, handle)` after
the handshake. A missing result means no live completed handshake. The result
contains both address limits only if both peers offered both extensions.
Changing the server address limit invalidates its classical session tickets.

After handshake confirmation, call `quic.send_nat_frame(mut e, handle, frame)`
only for a peer and addresses you have already approved. Servers can send
`multipath.AddAddress` with increasing sequence numbers and
`multipath.RemoveAddress` for an active sequence. Clients can send
`multipath.ReachOut` once per address in each positive, advancing round.
The peer's address offer limits active advertisements or addresses per round.

A nonzero offer requires a positive `pending_frames` bound per direction.
The sender returns `Limit` for a full queue or exhausted address budget.
Queued frames stay charged through staging and loss until acknowledged.
The next hint waits for that ACK. Success means queued. It proves neither
delivery to the peer application nor admission by that application.

Drain received 1-RTT hints with `quic.take_nat_frames(mut e, handle)`.
Receive overflow closes the connection with INTERNAL_ERROR. Check sequence
and round freshness even for authenticated hints, since retransmissions can
arrive late. No hint authorizes a probe or opens a path.

Use `quic.poll_with_origins(mut e, mut out, mut tx, now)` to get the deadline
and one origin for each newly appended output, in order. Match
`ConnectionPacket(handle)` against the intended connection. A
`ClosingPacket(handle)` belongs to the retired connection even if its slot
has been reused. `StatelessPacket` and `WakeTimer` have no connection.
A coalesced datagram counts once. Call `quic.committed` with the actual sent
datagram prefix, excluding timers. Staging alone proves no transmission.

To offer a second server address, bind both UDP sockets and call
`quic.set_preferred_address` before accepting connections. Pass the original
socket and the optional second socket to `quic.drive_listeners`. In a custom
event loop, use `quic.receive_preferred` for the second socket and
`quic.preferred_sources` after polling to select the socket for each datagram.
Clients automatically probe a same-family offer once the server has acknowledged a
spare client connection ID, which it needs to answer from the new address. A client
that has no spare ID to give stays on the original address.
Stream traffic continues on the original path until validation succeeds.

To enable address validation on reconnect, set a lifetime with
`quic.set_address_token_life` on the server. Address tokens are disabled by
default. The client can retrieve a token with `quic.take_address_token` and
present it once with `quic.connect_with_address_token` for the same server
address and name.

Enable session tickets with `quic.enable_tickets` and supply the full rotating key
set with `quic.set_ticket_keys`. Each row has an issuance time in Unix
milliseconds and a `handshake.TicketProtector` created from an opaque
`tls_ticket` Secret. Mint that Secret with `secret.ticket_key` and a host `Random`,
or supply the same key as a host grant on each peer. Use host randomness for
serving endpoints. The newest active key seals tickets. All keys in the decrypt
window can open them for the same server name, ALPN and QUIC version. The endpoint
keeps its replay history across key rotations.

| `TicketPolicy` field | Default |
| --- | --- |
| `encrypt_ms` | 12 hours |
| `decrypt_ms` | 24 hours |
| `replay_ns` | 10 seconds |
| `replay_entries` | 4,096 |

A client asks for tickets by default. Call `quic.set_keep_session_tickets` with `false`
before connecting if it will not resume. Clients move a ticket from `quic.take_session_ticket` into
`quic.connect_resuming`. Only the issuing endpoint accepts early data, only
once per ticket, and only while the ticket is within the replay window. A full
replay table declines early data. Set `replay_ns` to zero for 1-RTT resumption
only. A client that opts into early data can open and write streams before
`Connected`. On `EarlyDataRejected`, discard application state for those early
streams and open new streams after `Connected`.

Received stream and datagram events carry `early_data`. A `Readable` event
carries the flag for the life of a stream once any of its data or FIN arrived
in 0-RTT. The application decides which requests it can process early.

```sh
hirsel test . --all --frozen --package-store vendor --grant Tasks --grant Random --grant Clock --grant Net -j 2
```

Set `TransportConfig.certificates` to `quic.handshake.certificate_defaults()`
or supply `CertificateLimits` for both directions. The defaults admit 24 KiB
per DER entry and 64 KiB for the framed Certificate message, at most 10,921
minimal entries. The Handshake CRYPTO window grows to accommodate a larger
message limit. The other levels keep 64 KiB windows. Hello messages fit 8 KiB
and CertificateVerify signatures fit 4,627 bytes. Large flights span datagrams
and remain subject to the 3× address-validation budget.

Use `quic.connect_with_policy` on a dialer and `quic.set_tls_policy` on a
listener ALPN. Existing entry points use `Compatibility`. `BridgeHybrid1` and
`BridgeMlKem1024` require X25519MLKEM768 and pure ML-KEM-1024 respectively,
with AES-256-GCM/SHA-384 and a pinned Ed25519 or P-256 identity. Neither
allows tickets or early data. `OwnedHybrid1` still refuses pinned authentication:
its private PQ PKIX requirement is not implemented. `PublicWeb1` prefers the
hybrid group; X25519, P-256 and SHA-256 suites require `public_classical`.
No PQ group can negotiate a SHA-256 suite. PQ exchanges use host Random and
a fresh KEM, never PSK or 0-RTT. Classical tickets bind group, policy and epoch.
Advance the epoch across listeners to invalidate a ticket namespace.

After Finished, `quic.peer_evidence` reports the authenticated peer, negotiated
TLS parameters, resumption and early-data status. The verified name is present when the requested DNS name
matches a subjectAltName on the authenticated leaf. The issuer algorithm describes the leaf certificate;
pin authentication does not validate a PKIX chain. An anonymous client has no
peer evidence on the server.

Packet logging is off by default. Call `quic.set_qlog(mut endpoint, Some(capacity))`
to record events for connections opened or accepted afterwards, and drain them with
`quic.take_qlog`. The log records sent and received packets with frame summaries
(without keys, secrets or stateless reset tokens), path migrations and abandonments,
declared packet losses (with RFC 9002 packet- or time-threshold trigger), fired probe
timeouts, congestion-window or pacing wait state transitions with window and
bytes-in-flight metrics, and verified stateless resets. Events past `capacity` are
counted in `QlogBatch.dropped`. After a connection ends (`Closed` or `quic.close`),
its remaining events remain available to one `take_qlog` call before returning
`UnknownConnection`, bounded to at most `max(1, limits.connections)` undrained closed
logs (oldest dropped first); endpoints with logging off keep nothing after close.
