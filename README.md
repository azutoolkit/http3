# http3

[![CI](https://github.com/azutoolkit/http3/actions/workflows/ci.yml/badge.svg?branch=master)](https://github.com/azutoolkit/http3/actions/workflows/ci.yml)

QUIC (RFC 9000, 9001, 9002), QPACK (RFC 9204) and an HTTP/3 server (RFC 9114) in Crystal.

**Experimental.** The transport is written in Crystal on top of OpenSSL's TLS 1.3 handshake and ciphers. It passes
its conformance suite and interoperates with the clients listed below, and it has not served production traffic yet.

## Requirements

* Crystal 1.22.1 or newer.
* OpenSSL **3.5 or newer** at build and run time: QUIC's handshake uses its QUIC-TLS interface.
  `HTTP3::Server.available?` says whether the program has it; `HTTP3::Server.new` raises
  `QUIC::TLS::UnsupportedError` otherwise.
* The [http2](https://github.com/azutoolkit/http2) shard, for Huffman coding and the rules of well-formed requests
  that HTTP/2 and HTTP/3 share.

## Usage

```crystal
require "http3"

context = OpenSSL::SSL::Context::Server.new
context.certificate_chain = "cert.pem"
context.private_key = "key.pem"

server = HTTP3::Server.new(context) do |ctx|
  ctx.response.content_type = "text/plain"
  ctx.response.print "Hello over #{ctx.request.version}"
end
server.bind("0.0.0.0", 4433)
server.listen
```

The handler is the standard library's: an `HTTP::Handler` chain or a block that takes an `HTTP::Server::Context`.
`server.close` tells clients to go away (GOAWAY), serves the requests in flight and closes the connections.

`require "http3/quic"` alone gives the transport: `QUIC::Server` hands each connection to a block, and a connection's
streams are `IO`s.

## Limits

`HTTP3::Config` (and `HTTP3::Config#quic`) bound what a client can make the server hold or do: flow control
windows, requests per connection, field section size, a deadline for request headers, idle and handshake timeouts,
a budget for frames and streams that carry no request, connections served at once. Address validation (Retry) is
used once many handshakes are in progress, or always (`server.quic.retry`).

## What is not implemented

* 0-RTT: never accepted (replayable).
* Connection migration: announced as disabled; a client whose address changes opens a new connection.
* ECN, DATAGRAM frames, QUIC version 2.
* QPACK's dynamic table: this endpoint announces a capacity of zero and encodes with the static table and Huffman
  coding, which RFC 9204 allows.
* Server push, extended CONNECT (WebSockets over HTTP/3), and an HTTP/3 client beyond the one the specs use.

## Conformance

* `crystal spec`: RFC 9001 Appendix A and RFC 9000 Appendix A vectors, a client and a server joined by a link that
  loses, reorders, repeats and corrupts datagrams, the server over real sockets, the HTTP/3 rules one by one.
* [h3spec](https://github.com/kazu-yamamoto/h3spec) 0.1.15, with and without Retry: every case passes except the
  one that needs 0-RTT, which h3spec skips. `script/conformance.sh` runs it.
* Interoperates with aioquic 1.x and with curl (ngtcp2 and nghttp3): requests, large uploads and downloads,
  concurrent streams, Retry, AES-GCM and ChaCha20-Poly1305.
* The QPACK static table and codec are checked against lsqpack in both directions.

## Contributing

See [CONTRIBUTING.md](CONTRIBUTING.md). Report vulnerabilities privately, as [SECURITY.md](SECURITY.md) describes.

## License

MIT, see [LICENSE](LICENSE)
