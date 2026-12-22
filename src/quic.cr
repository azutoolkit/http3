require "log"
require "socket"
require "./quic/error"
require "./quic/reader"
require "./quic/varint"
require "./quic/connection_id"
require "./quic/packet"
require "./quic/frame"
require "./quic/crypto/hkdf"
require "./quic/crypto/keys"
require "./quic/crypto/protection"
require "./quic/transport_parameters"
require "./quic/tls"
require "./quic/range_set"
require "./quic/send_buffer"
require "./quic/recv_buffer"
require "./quic/pacer"
require "./quic/slow_start"
require "./quic/recovery"
require "./quic/ack_tracker"
require "./quic/connection"
require "./quic/batch"
require "./quic/server"

# QUIC version 1 (RFC 9000, 9001, 9002): the transport HTTP/3 runs on.
#
# The protocol is written without sockets or clocks of its own: datagrams and
# the time go in, datagrams come out, so every rule can be tested in memory.
module QUIC
  Log = ::Log.for("quic")

  VERSION_1 = 0x00000001_u32

  # The versions this implementation speaks, preferred first.
  SUPPORTED_VERSIONS = [VERSION_1]
end
