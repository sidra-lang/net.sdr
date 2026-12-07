# net.sdr

Unified networking stack for Sidra (`ByteStream`, TLS 1.2/1.3, HTTP/HTTPS, and WebSocket `ws://`/`wss://`).

## Modules

- `net.stream` — `concept ByteStream` implemented for `sys.net.TcpStream` and `net.tls.TlsStream`
- `net.tls` — OpenSSL 3 native TLS client (`TlsStream`, SNI + system CA verification)
- `net.ws` — Pure-Sidra RFC 6455 WebSocket server & client generic over `ByteStream` (zero OpenSSL dependency for plain `ws://`)
- `net.wss` — WebSocket over TLS (`wssConnect`, returning `WsConn TlsStream`)
- `net.http` — HTTP/1.1 & HTTPS client generic over `ByteStream` (`httpGet`, `httpsGet`, `httpsPost`, `httpsRequest`, chunked decoding, `urlEncode`)
- `net.udp` — Pure-Sidra POSIX UDP sockets (`udpBind`, `udpSendTo`, `udpRecvTimeout`, `udpPrimaryIpv4`, `udpResolveIpv4`) via direct libc FFI
- `net.dtls` — Pure-Sidra OpenSSL 3 DTLS 1.2 adapter (`dtlsCreateContext`, `dtlsNewSession`, `dtlsFeed`, `dtlsDrain`, `dtlsRead`, `dtlsWrite`, mutual SHA-256 fingerprint verification) via direct OpenSSL FFI
- `net.ice` — Pure-Sidra SDP Offer/Answer, STUN (RFC 5389), SHA-1/HMAC-SHA1, CRC32, and ICE `srflx` gathering & connectivity checks (zero FFI)
- `net.sctp` — Pure-Sidra SCTP over DTLS (RFC 4960/8831, CRC32c, fragmentation/reassembly, SACK & RTO retransmission) and DCEP (RFC 8832, zero FFI)
- `net.webrtc` — Pure-Sidra `Send`-safe WebRTC DataChannel server (`WebRtcServer`, `DataChannel`, `webrtcAcceptOffer`, zero FFI)

## Test

```sh
sidra test
```
