module HTTP3
  # What a server allows its clients. The defaults are safe for a server
  # exposed to the Internet.
  class Config
    # The QUIC connections: flow control windows, stream limits, timeouts.
    # `QUIC::Config#max_streams_bidi` is the requests a client may have in
    # flight on one connection.
    property quic : QUIC::Config = QUIC::Config.new

    # Largest field section accepted, in bytes: each field counts for its
    # name, its value and 32 bytes (RFC 9114, section 4.2.2).
    property max_field_section_size : Int32 = 16_384

    # Time a client has to send the header section of a request once it
    # opened the stream.
    property header_timeout : Time::Span = 10.seconds

    # Time one read of a request body may wait for the client.
    property read_timeout : Time::Span = 30.seconds

    # Time one write may wait for a client that stopped reading.
    property write_timeout : Time::Span = 30.seconds

    # Frames and streams that cost the server work without moving a request
    # forward (unknown frames and streams, empty DATA frames, requests
    # refused) a client may send at once, and each second after that. More
    # ends the connection.
    property control_burst : Int32 = 1000
    property control_rate : Int32 = 33

    # How long `Server#close` waits for the requests in flight.
    property drain_timeout : Time::Span = 30.seconds
  end
end
