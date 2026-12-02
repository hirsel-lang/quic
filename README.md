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

Run the package laws with `hirsel test . --locked`.
