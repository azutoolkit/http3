module QUIC
  # The limits of a connection. The defaults suit a server on the open
  # internet: every one bounds memory or time a peer can take.
  class Config
    # The connection is closed, silently, after this long without a packet
    # from the peer.
    property max_idle_timeout : Time::Span = 30.seconds
    # The handshake must be complete this long after the first packet.
    property handshake_timeout : Time::Span = 10.seconds
    # Bytes the peer may send on all streams together before this endpoint
    # reads some: the receive window of the connection.
    property max_data : UInt64 = 1_048_576_u64
    # The receive window of one stream. It grows, up to three quarters of
    # `max_data`, while the stream is read faster than the data comes.
    property max_stream_data : UInt64 = 262_144_u64
    # Streams the peer may have open at once.
    property max_streams_bidi : UInt64 = 100_u64
    property max_streams_uni : UInt64 = 16_u64
    # How long an acknowledgement may wait for a second packet.
    property max_ack_delay : Time::Span = 25.milliseconds
    # Bytes written to a stream and not sent yet, before a write waits.
    property send_buffer_size : Int32 = 262_144
    # Bytes a stream holds at most until they are acknowledged, sent or not. A
    # download gets no faster than this in a round trip.
    property send_window_size : Int32 = 4_194_304
    # Handshake data held out of order, per encryption level.
    property crypto_buffer_size : Int32 = 65_536

    def transport_parameters : TransportParameters
      params = TransportParameters.new
      params.max_idle_timeout = max_idle_timeout.total_milliseconds.to_u64
      params.initial_max_data = max_data
      params.initial_max_stream_data_bidi_local = max_stream_data
      params.initial_max_stream_data_bidi_remote = max_stream_data
      params.initial_max_stream_data_uni = max_stream_data
      params.initial_max_streams_bidi = max_streams_bidi
      params.initial_max_streams_uni = max_streams_uni
      params.max_ack_delay = max_ack_delay.total_milliseconds.to_u64
      params.max_udp_payload_size = Connection::MAX_UDP_PAYLOAD_SIZE.to_u64
      params.active_connection_id_limit = Connection::PEER_CID_LIMIT.to_u64
      # a peer whose address changes under it is followed; it must not do so on
      # purpose, or its next address could be another server behind a balancer
      params.disable_active_migration = true
      params
    end
  end
end
