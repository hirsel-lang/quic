# QUIC for Hirsel

`hirsel.ai/quic` implements QUIC v1 (RFC 9000), including TLS 1.3 packet protection
(RFC 9001) and loss recovery (RFC 9002). It requires Hirsel 0.4.4.

Create a client or server endpoint with `quic.endpoint`. Applications open
connections and streams through the endpoint and consume its events. Use
`quic.drive` to run a UDP socket against the endpoint, or integrate your own
event loop with `quic.receive_datagram`, `quic.poll`, and `quic.committed`.
Connection and endpoint settings control stream credit, flow control, and
datagram buffering.

Run the package laws with `hirsel test . --locked`.
