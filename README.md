# QUIC for Hirsel

`hirsel.ai/quic` implements QUIC v1 (RFC 9000), including TLS 1.3 packet protection
(RFC 9001) and loss recovery (RFC 9002). It requires Hirsel 0.4.4.

Create a client or server endpoint with `quic.endpoint`. Applications open
connections and streams through the endpoint and consume its events. Use
`quic.drive` to run a UDP socket against the endpoint, or integrate your own
event loop with `quic.receive_datagram`, `quic.poll`, and `quic.committed`.
Connection and endpoint settings control stream credit, flow control, and
datagram buffering. Set `FlowPolicy.congestion_controller` to
`Controller.Bbr2` to select BBRv2.

CertificateVerify supports Ed25519, ECDSA P-256, and RSA-PSS with SHA-256
and an RSA encryption key. Local identities sign with Ed25519 or P-256.

To enable address validation on reconnect, set a lifetime with
`quic.set_address_token_life` on the server. Address tokens are disabled by
default. The client can retrieve a token with `quic.take_address_token` and
present it once with `quic.connect_with_address_token` for the same server
address and name.

Enable session tickets with `quic.enable_tickets` and supply the full rotating key
set with `quic.set_ticket_keys`. Each row has an issuance time in Unix
milliseconds and a `handshake.TicketProtector` created from a host-granted Secret
with `wrap aead(chacha20-poly1305)` rights. Use host randomness for serving
endpoints. The newest active key seals tickets. All keys in the decrypt window
can open them for the same server name and ALPN. The endpoint keeps its replay
history across key rotations.

| `TicketPolicy` field | Default |
| --- | --- |
| `encrypt_ms` | 12 hours |
| `decrypt_ms` | 24 hours |
| `replay_ns` | 10 seconds |
| `replay_entries` | 4,096 |

Clients move a ticket from `quic.take_session_ticket` into
`quic.connect_resuming`. Only the issuing endpoint accepts early data, only
once per ticket, and only while the ticket is within the replay window. A full
replay table declines early data. Set `replay_ns` to zero for 1-RTT resumption
only. A client that opts into early data can open and write streams before
`Connected`. On `EarlyDataRejected`, discard application state for those early
streams and open new streams after `Connected`.

Received stream and datagram events carry `early_data`. A `Readable` event
carries the flag for the life of a stream once any of its data or FIN arrived
in 0-RTT. The application decides which requests it can process early.

Run the package laws with a disposable key for the host-grant opacity fixture.

```sh
HIRSEL_QUIC_TEST_TICKET_KEY='quic opacity law fixture key v1!' hirsel test . --locked
```
