require "./config"
require "./stream"
require "./send_queue"

module QUIC
  # One QUIC connection, client or server side (RFC 9000).
  #
  # It owns no socket and reads no clock: `receive` takes a datagram that
  # arrived, `transmit` gives the next datagram to send, `timeout` says when
  # `handle_timeout` must be called at the latest, and every one of them is
  # told the time. Whoever drives it (see `Server`) calls `transmit` until it
  # returns nil after each of the others, and whenever `on_wake` is called.
  class Connection
    # The largest datagram this endpoint sends. Every path QUIC works on
    # carries 1200 bytes (RFC 9000, section 14); it does not probe for more.
    MAX_DATAGRAM_SIZE = 1200
    # The largest datagram this endpoint reads.
    MAX_UDP_PAYLOAD_SIZE = 1472
    # The size of the connection IDs this endpoint gives out.
    LOCAL_CID_SIZE = 8
    # Connection IDs of the peer held at once (active_connection_id_limit).
    PEER_CID_LIMIT = 2
    # Connection IDs given out over the life of a connection.
    MAX_ISSUED_CIDS = 64
    # RETIRE_CONNECTION_ID frames waiting to be sent (RFC 9000, section 5.1.2).
    MAX_PENDING_RETIRES = 8
    # Packets after which the keys are updated: under every AEAD's limit.
    KEY_UPDATE_AFTER = 1_u64 << 22

    enum State
      Handshaking
      Established
      # CONNECTION_CLOSE was sent: only it is sent again, for three PTOs.
      Closing
      # The peer closed: nothing is sent, for three PTOs.
      Draining
      Closed
    end

    # :nodoc:
    class PacketSpace
      property rx : Crypto::Keys?
      property tx : Crypto::Keys?
      property next_number = 0_u64
      getter acks = AckTracker.new
      getter crypto_send = SendBuffer.new
      getter crypto_recv = RecvBuffer.new
      property? discarded = false
      # Ack-eliciting packets to send whatever the congestion window says.
      property probes = 0
    end

    getter state : State = State::Handshaking
    getter config : Config
    getter? server : Bool
    # The error that closed the connection, the peer's or this endpoint's.
    getter close_error : ConnectionClosed?
    # The connection ID packets to the peer carry.
    getter dcid : ConnectionID
    # The connection IDs the peer may address this endpoint with.
    getter local_cids = Hash(UInt64, ConnectionID).new
    getter recovery = Recovery.new
    getter peer_parameters : TransportParameters?
    getter? handshake_complete : Bool = false
    getter? handshake_confirmed : Bool = false
    getter? address_validated : Bool
    # The peer's address and this endpoint's, when the connection runs over
    # a socket. The peer showed that it receives there: while a new address is
    # being checked, this is still the one before.
    getter remote_address : Socket::IPAddress?
    property local_address : Socket::IPAddress?
    # Whether the peer is asked for a sign of life before the idle timeout,
    # because something waits for this endpoint.
    getter? keep_alive : Bool = false
    # Called, outside the calls of the driver, when there is something to
    # send: a stream was written, opened, reset.
    property on_wake : Proc(Nil)?
    # Called with a connection ID given out (true) or retired (false).
    property on_connection_id : Proc(ConnectionID, Bool, Nil)?
    # Gives the stateless reset token of a connection ID of this endpoint.
    property reset_token : Proc(ConnectionID, Bytes)?

    @mutex = Mutex.new(:reentrant)
    @spaces : StaticArray(PacketSpace, 3)
    @tls : TLS::Session
    @scid : ConnectionID
    @original_dcid : ConnectionID
    @retry_scid : ConnectionID?
    @token : Bytes = Bytes.empty
    @local_parameters : TransportParameters

    @bytes_received = 0_u64
    @bytes_sent = 0_u64
    @idle_deadline : Time::Instant
    @handshake_deadline : Time::Instant?
    @close_deadline : Time::Instant?
    @idle_timeout : Time::Span
    @sent_since_receive = false
    @timer_base : Time::Instant

    @close_frame : Frame::ConnectionClose?
    @close_pending = false
    @close_received = 0

    # 1-RTT key update (RFC 9001, section 6)
    @key_phase = false
    @rx_next : Crypto::Keys?
    @rx_previous : Crypto::Keys?
    @phase_first_received : UInt64?
    @phase_first_sent : UInt64?
    @phase_sent = 0_u64
    @phase_acked = false
    @decrypt_failures = 0_u64

    # peer connection IDs: sequence, ID, stateless reset token
    @peer_cids = [] of {UInt64, ConnectionID, Bytes?}
    @peer_retire_prior_to = 0_u64
    @next_cid_sequence = 0_u64
    @got_retry = false
    @got_server_packet = false

    def self.server(config : Config, context : OpenSSL::SSL::Context::Server, now : Time::Instant, *,
                    scid : ConnectionID, dcid : ConnectionID, initial_dcid : ConnectionID,
                    original_dcid : ConnectionID = initial_dcid, retry_scid : ConnectionID? = nil,
                    address_validated : Bool = false, reset_token : Proc(ConnectionID, Bytes)? = nil) : Connection
      params = config.transport_parameters
      params.original_destination_connection_id = original_dcid
      params.initial_source_connection_id = scid
      params.retry_source_connection_id = retry_scid
      params.stateless_reset_token = reset_token.try(&.call(scid))
      tls = TLS::Session.server(context, params.to_slice)
      new(config, tls, params, now, server: true, scid: scid, dcid: dcid, initial_dcid: initial_dcid,
        address_validated: address_validated, reset_token: reset_token)
    end

    def self.client(config : Config, context : OpenSSL::SSL::Context::Client, hostname : String, alpn : String,
                    now : Time::Instant) : Connection
      scid = ConnectionID.random(LOCAL_CID_SIZE)
      dcid = ConnectionID.random(LOCAL_CID_SIZE)
      params = config.transport_parameters
      params.initial_source_connection_id = scid
      tls = TLS::Session.client(context, params.to_slice, hostname, alpn)
      connection = new(config, tls, params, now, server: false, scid: scid, dcid: dcid, initial_dcid: dcid,
        address_validated: true, reset_token: nil)
      connection.start
      connection
    end

    protected def initialize(@config, @tls, @local_parameters, now : Time::Instant, *, @server, scid : ConnectionID,
                             @dcid, initial_dcid : ConnectionID, @address_validated, @reset_token)
      @scid = scid
      @original_dcid = initial_dcid
      @spaces = StaticArray(PacketSpace, 3).new { PacketSpace.new }
      @local_cids[0_u64] = scid
      @next_cid_sequence = 1_u64
      @peer_cids << {0_u64, @dcid, nil}
      @idle_timeout = config.max_idle_timeout
      @idle_deadline = now + @idle_timeout
      @timer_base = now
      @handshake_deadline = now + config.handshake_timeout
      install_initial_keys(initial_dcid)
      setup_streams
    end

    protected def start : Nil
      @tls.start
      process_tls
    end

    private def install_initial_keys(dcid : ConnectionID) : Nil
      keys = Crypto.initial_keys(dcid)
      space = @spaces[Space::Initial.value]
      space.rx = server? ? keys.client : keys.server
      space.tx = server? ? keys.server : keys.client
    end

    # :nodoc:
    def synchronize(&)
      @mutex.synchronize { yield }
    end

    def closed? : Bool
      @state.closed?
    end

    # Whether the connection still carries streams.
    def open? : Bool
      @state.handshaking? || @state.established?
    end

    # Whether the peer acknowledged everything the streams were given. What it
    # did not is lost when the connection closes.
    def delivered? : Bool
      synchronize { @streams.each_value.all?(&.delivered?) }
    end

    # How many bidirectional streams the peer may have opened so far.
    def stream_limit : UInt64
      synchronize { @max_peer_bidi }
    end

    def alpn_protocol : String?
      @tls.alpn_protocol
    end

    # ------------------------------------------------------------- receiving

    # Takes a datagram from the peer, that came from the address *from*.
    def receive(datagram : Bytes, now : Time::Instant, from : Socket::IPAddress? = nil) : Nil
      synchronize do
        case @state
        when .closed?, .draining?
          return
        when .closing?
          # say it again, less and less often
          @close_received += 1
          @close_pending = true if @close_received & (@close_received - 1) == 0
          return
        end

        @elsewhere = from == @peer ? nil : from
        if @elsewhere
          # the address can't change before the handshake is confirmed
          return unless server? && handshake_confirmed?
        else
          arrived(datagram.size, now)
        end
        begin
          receive_packets(datagram, now)
        rescue ex : TransportError
          close_with(ex.code, ex.message || "", frame_type: ex.frame_type, application: false, now: now)
        end
      end
    end

    private def receive_packets(datagram : Bytes, now : Time::Instant) : Nil
      offset = 0
      while offset < datagram.size && open?
        rest = datagram + offset
        header = begin
          Packet.parse(rest, LOCAL_CID_SIZE)
        rescue DecodeError
          return
        end
        offset += header.size
        receive_packet(header, rest[0, header.size], datagram.size, now)
      end
    end

    private def receive_packet(header : Packet::Header, packet : Bytes, datagram_size : Int32, now : Time::Instant) : Nil
      case header.type
      in .initial?   then space_id = Space::Initial
      in .handshake? then space_id = Space::Handshake
      in .one_rtt?   then space_id = Space::Application
      in .retry?     then return receive_retry(header, packet, now)
      in .version_negotiation?
        return receive_version_negotiation(header, now)
      in .zero_rtt?, .unsupported?
        return
      end

      unless known_destination?(header)
        # a stateless reset looks like a packet with any connection ID
        detect_stateless_reset(packet) if space_id.application?
        return
      end
      # a server's Initial packets come in datagrams of 1200 bytes at least
      return if server? && space_id.initial? && datagram_size < MAX_DATAGRAM_SIZE

      space = @spaces[space_id.value]
      opened = open_packet(space, header, packet)
      unless opened
        detect_stateless_reset(packet) if space_id.application?
        return
      end

      reserved = header.type.long? ? 0x0c_u8 : 0x18_u8
      raise TransportError.protocol_violation("reserved header bits are set") if opened.first_byte & reserved != 0
      return if space.acks.duplicate?(opened.number)

      unless server? || @got_server_packet
        # the server chose its connection ID: packets go to it from now on
        @got_server_packet = true
        @dcid = header.scid
        @peer_cids[0] = {0_u64, @dcid, nil}
      end

      if server? && space_id.handshake?
        # only a client that got the Initial packets can send this
        @address_validated = true
        discard_space(Space::Initial)
      end

      newest = space.acks.largest.try { |largest| opened.number > largest }
      @probing = true
      ack_eliciting = receive_frames(space_id, opened.payload, header, now)
      if (address = @elsewhere) && open?
        @path_response_size = datagram_size
        follow(address, datagram_size, now) if newest && !@probing
      end
      space.acks.received(opened.number, ack_eliciting, now, space_id.application? ? @config.max_ack_delay : nil)

      @idle_deadline = now + idle_period
      @sent_since_receive = false
    end

    private def known_destination?(header : Packet::Header) : Bool
      return true if @local_cids.each_value.any? { |cid| cid == header.dcid }
      # until it has an answer, a client addresses the ID it made up
      server? && header.type.initial? && header.dcid == @original_dcid
    end

    private def open_packet(space : PacketSpace, header : Packet::Header, packet : Bytes) : Packet::Opened?
      keys = space.rx || return nil
      first, number_size = Packet.unmask(keys, packet, header)

      if header.type.one_rtt?
        return nil unless handshake_complete?
        keys, update = application_keys(first, number_size, packet, header, space) || return nil
      end

      opened = Packet.open(keys, packet, header, first, number_size, space.acks.largest)
      unless opened
        @decrypt_failures += 1
        raise TransportError.aead_limit_reached("too many packets failed authentication") if @decrypt_failures >= keys.suite.integrity_limit
        return nil
      end

      if update
        # the peer must not update again before it saw this endpoint use the
        # keys of the current phase (RFC 9001, section 6.2)
        raise TransportError.key_update_error("key update before the last one was answered") if @rx_previous && @phase_sent == 0
        update_keys(opened.number)
      end
      if header.type.one_rtt?
        first_received = @phase_first_received
        @phase_first_received = opened.number if first_received.nil? || opened.number < first_received
      end
      opened
    end

    # The keys for a 1-RTT packet, by its key phase bit, and whether using
    # them is a key update by the peer.
    private def application_keys(first : UInt8, number_size : Int32, packet : Bytes, header : Packet::Header,
                                 space : PacketSpace) : {Crypto::Keys, Bool}?
      current = space.rx || return nil
      return {current, false} if (first & 0x04 != 0) == @key_phase

      truncated = 0_u64
      number_size.times { |i| truncated = (truncated << 8) | packet[header.pn_offset + i] }
      number = Packet.decode_number(space.acks.largest, truncated, number_size * 8)

      first_received = @phase_first_received
      # nothing came with the current keys yet, or this was sent before what did
      if (previous = @rx_previous) && (first_received.nil? || number < first_received)
        return {previous, false}
      end

      return nil unless handshake_confirmed?
      @rx_next ||= current.next
      {@rx_next.not_nil!, true}
    end

    private def update_keys(first_received : UInt64?) : Nil
      space = @spaces[Space::Application.value]
      rx = space.rx || return
      tx = space.tx || return
      @rx_previous = rx
      space.rx = @rx_next || rx.next
      @rx_next = nil
      space.tx = tx.next
      @key_phase = !@key_phase
      @phase_first_received = first_received
      @phase_first_sent = nil
      @phase_sent = 0_u64
      @phase_acked = false
    end

    private def detect_stateless_reset(packet : Bytes) : Nil
      return if packet.size < 21
      tail = packet[packet.size - 16, 16]
      return unless @peer_cids.any? { |(_, _, token)| token && Crypto.same?(token, tail) }
      @close_error = ConnectionClosed.new(0_u64, false, true, "stateless reset")
      finish
    end

    private def receive_retry(header : Packet::Header, packet : Bytes, now : Time::Instant) : Nil
      return if server? || @got_retry || @got_server_packet
      return if header.token.empty? || header.scid == @dcid
      tag = Crypto.retry_tag(@original_dcid, packet[0, packet.size - Packet::RETRY_TAG_SIZE])
      return unless Crypto.same?(tag, packet[packet.size - Packet::RETRY_TAG_SIZE, Packet::RETRY_TAG_SIZE])

      @got_retry = true
      @retry_scid = header.scid
      @token = header.token.dup
      @dcid = header.scid
      @peer_cids[0] = {0_u64, @dcid, nil}
      install_initial_keys(@dcid)

      # the first flight goes again, with the token
      space = @spaces[Space::Initial.value]
      @recovery.discard(Space::Initial)
      space.crypto_send.lost(0_u64, space.crypto_send.sent, false)
    end

    private def receive_version_negotiation(header : Packet::Header, now : Time::Instant) : Nil
      return if server? || @got_server_packet
      # a packet that lists the version in use is not an answer to it
      return if header.versions.includes?(VERSION_1)
      @close_error = ConnectionClosed.new(0_u64, false, true, "the server speaks none of this client's QUIC versions")
      finish
    end

    # Handles the frames of a packet. Returns whether it elicits an
    # acknowledgement.
    private def receive_frames(space : Space, payload : Bytes, header : Packet::Header, now : Time::Instant) : Bool
      raise TransportError.protocol_violation("packet without a frame") if payload.empty?
      reader = Reader.new(payload)
      ack_eliciting = false

      until reader.done?
        frame = Frame.decode(reader)
        unless space.application? || frame.is_a?(Frame::Padding | Frame::Ping | Frame::Ack | Frame::Crypto) ||
               (frame.is_a?(Frame::ConnectionClose) && !frame.application?)
          raise TransportError.protocol_violation("#{frame.class.name} in a #{space} packet")
        end
        ack_eliciting = true if frame.ack_eliciting?
        receive_frame(space, frame, header, now)
        return ack_eliciting unless open?
      end
      ack_eliciting
    end

    private def receive_frame(space : Space, frame : Frame, header : Packet::Header, now : Time::Instant) : Nil
      @probing = false unless frame.is_a?(Frame::Padding | Frame::PathChallenge | Frame::PathResponse | Frame::NewConnectionID)
      case frame
      in Frame::Padding, Frame::Ping
      in Frame::Ack           then receive_ack(space, frame, now)
      in Frame::Crypto        then receive_crypto(space, frame)
      in Frame::Stream        then receive_stream(frame)
      in Frame::ResetStream   then receive_reset_stream(frame)
      in Frame::StopSending   then receive_stop_sending(frame)
      in Frame::MaxData       then receive_max_data(frame)
      in Frame::MaxStreamData then receive_max_stream_data(frame)
      in Frame::MaxStreams    then receive_max_streams(frame)
      in Frame::DataBlocked, Frame::StreamsBlocked
      in Frame::StreamDataBlocked
        stream_for(frame.stream_id, receiving: true)
      in Frame::NewConnectionID    then receive_new_connection_id(frame)
      in Frame::RetireConnectionID then receive_retire_connection_id(frame, header)
      in Frame::PathChallenge
        # answer the latest only: a flood of challenges queues one response
        @path_response = {frame.data.dup, @elsewhere}
      in Frame::PathResponse
        receive_path_response(frame.data, now)
      in Frame::NewToken
        raise TransportError.protocol_violation("NEW_TOKEN from a client") if server?
      in Frame::HandshakeDone
        raise TransportError.protocol_violation("HANDSHAKE_DONE from a client") if server?
        confirm_handshake
      in Frame::ConnectionClose
        receive_close(frame, now)
      in Frame
        raise TransportError.internal_error("unhandled frame")
      end
    end

    private def receive_ack(space_id : Space, frame : Frame::Ack, now : Time::Instant) : Nil
      space = @spaces[space_id.value]
      return if space.discarded?

      exponent = space_id.application? ? (@peer_parameters.try(&.ack_delay_exponent) || 3_u64) : 3_u64
      delay = frame.delay > (1_u64 << 40) ? 1.hour : (frame.delay << exponent).microseconds
      # a client keeps probing until the server shows it has the handshake keys
      reset_pto = server? || handshake_confirmed? || space_id.handshake?
      acked, lost = @recovery.on_ack_received(space_id, frame, delay, space.next_number, now, reset_pto)
      @timer_base = now unless acked.empty?

      acked.each { |packet| packet.frames.each { |sent| frame_acked(space_id, sent, packet) } }
      lost.each { |packet| packet.frames.each { |sent| frame_lost(space_id, sent) } }
      space.probes = 0 unless acked.empty?
    end

    private def receive_crypto(space_id : Space, frame : Frame::Crypto) : Nil
      space = @spaces[space_id.value]
      buffer = space.crypto_recv
      if frame.offset + frame.data.size > buffer.read_offset + @config.crypto_buffer_size
        raise TransportError.crypto_buffer_exceeded("handshake data too far ahead")
      end
      buffer.receive(frame.offset, frame.data)

      available = buffer.available
      return if available == 0
      data = Bytes.new(available)
      buffer.read(data)
      @tls.receive(space_id.level, data)
      process_tls
    end

    # Takes what TLS produced: keys, handshake data, the peer's parameters.
    private def process_tls : Nil
      while secret = @tls.secrets.shift?
        next if secret.level.early_data?
        space = @spaces[Space.of(secret.level).value]
        if secret.write?
          space.tx = secret.keys
        else
          space.rx = secret.keys
        end
      end

      while output = @tls.output.shift?
        @spaces[Space.of(output[0]).value].crypto_send.write(output[1])
      end

      if @peer_parameters.nil? && (encoded = @tls.peer_transport_parameters)
        apply_peer_parameters(TransportParameters.decode(encoded, from_client: server?))
      end

      complete_handshake if @tls.handshake_complete? && !@handshake_complete
    end

    private def apply_peer_parameters(params : TransportParameters) : Nil
      unless params.initial_source_connection_id == @dcid
        raise TransportError.transport_parameter_error("initial_source_connection_id is not the peer's connection ID")
      end

      unless server?
        unless params.original_destination_connection_id == @original_dcid
          raise TransportError.transport_parameter_error("original_destination_connection_id is not the one this client chose")
        end
        unless params.retry_source_connection_id == @retry_scid
          raise TransportError.transport_parameter_error("retry_source_connection_id does not match the Retry packet")
        end
        @peer_cids[0] = {0_u64, @dcid, params.stateless_reset_token}
      end

      @peer_parameters = params
      @recovery.max_ack_delay = params.max_ack_delay.milliseconds
      if params.max_idle_timeout > 0
        @idle_timeout = Math.min(@idle_timeout, params.max_idle_timeout.milliseconds)
      end
      apply_peer_stream_limits(params)
    end

    private def complete_handshake : Nil
      raise TransportError.transport_parameter_error("no transport parameters") unless @peer_parameters
      @handshake_complete = true
      @handshake_deadline = nil
      @state = State::Established
      if server?
        # the client's Finished proves it has the handshake keys
        @handshake_done_pending = true
        confirm_handshake
      end
      @handshake_signal.close
    end

    @handshake_done_pending = false

    private def confirm_handshake : Nil
      return if @handshake_confirmed
      @handshake_confirmed = true
      discard_space(Space::Initial)
      discard_space(Space::Handshake)
      issue_connection_ids
    end

    private def discard_space(id : Space) : Nil
      space = @spaces[id.value]
      return if space.discarded?
      space.discarded = true
      space.rx = nil
      space.tx = nil
      @recovery.discard(id)
    end

    private def receive_close(frame : Frame::ConnectionClose, now : Time::Instant) : Nil
      @close_error = ConnectionClosed.new(frame.error_code, frame.application?, true, frame.reason)
      @state = State::Draining
      @close_deadline = now + @recovery.pto(Space::Application) * 3
      release
    end

    # --------------------------------------------------------- connection IDs

    private def issue_connection_ids : Nil
      peer_limit = @peer_parameters.try(&.active_connection_id_limit) || 2_u64
      while @local_cids.size < Math.min(peer_limit, 2_u64) && @next_cid_sequence < MAX_ISSUED_CIDS
        cid = ConnectionID.random(LOCAL_CID_SIZE)
        sequence = @next_cid_sequence
        @next_cid_sequence += 1
        @local_cids[sequence] = cid
        @on_connection_id.try(&.call(cid, true))
        token = @reset_token.try(&.call(cid)) || Random::Secure.random_bytes(16)
        @control << Frame::NewConnectionID.new(sequence, 0_u64, cid, token)
      end
    end

    private def receive_new_connection_id(frame : Frame::NewConnectionID) : Nil
      raise TransportError.protocol_violation("NEW_CONNECTION_ID from a peer without connection IDs") if @dcid.empty?

      if frame.sequence < @peer_retire_prior_to
        # already retired by an earlier frame: say so again
        queue_retire(frame.sequence)
        return
      end

      if known = @peer_cids.find { |(sequence, _, _)| sequence == frame.sequence }
        raise TransportError.protocol_violation("connection ID sequence used twice") unless known[1] == frame.connection_id
        return
      end
      if @peer_cids.any? { |(_, cid, _)| cid == frame.connection_id }
        raise TransportError.protocol_violation("connection ID issued twice")
      end

      @peer_cids << {frame.sequence, frame.connection_id, frame.reset_token}

      if frame.retire_prior_to > @peer_retire_prior_to
        @peer_retire_prior_to = frame.retire_prior_to
        retired, @peer_cids = @peer_cids.partition { |(sequence, _, _)| sequence < frame.retire_prior_to }
        retired.each { |(sequence, _, _)| queue_retire(sequence) }
        unless @peer_cids.any? { |(_, cid, _)| cid == @dcid }
          @dcid = @peer_cids.min_by(&.[0])[1]
        end
      end

      if @peer_cids.size > PEER_CID_LIMIT
        raise TransportError.connection_id_limit_error("more connection IDs than active_connection_id_limit")
      end
    end

    private def queue_retire(sequence : UInt64) : Nil
      pending = @control.count(&.is_a?(Frame::RetireConnectionID))
      raise TransportError.connection_id_limit_error("too many connection IDs to retire") if pending >= MAX_PENDING_RETIRES
      @control << Frame::RetireConnectionID.new(sequence)
    end

    private def receive_retire_connection_id(frame : Frame::RetireConnectionID, header : Packet::Header) : Nil
      raise TransportError.protocol_violation("retiring a connection ID that was not issued") if frame.sequence >= @next_cid_sequence
      cid = @local_cids[frame.sequence]? || return
      raise TransportError.protocol_violation("retiring the connection ID the packet was sent to") if cid == header.dcid

      @local_cids.delete(frame.sequence)
      @on_connection_id.try(&.call(cid, false))
      issue_connection_ids
    end

    # ---------------------------------------------------------------- timers

    private def idle_period : Time::Span
      Math.max(@idle_timeout, @recovery.pto(Space::Application) * 3)
    end

    def keep_alive=(value : Bool) : Nil
      synchronize do
        return if value == @keep_alive
        @keep_alive = value
      end
      wake if value
    end

    # Halfway to the idle timeout, unless something was sent that the peer
    # must acknowledge.
    private def keep_alive_at : Time::Instant?
      return nil if !@keep_alive || !@state.established? || @sent_since_receive || datagram_limit == 0
      @idle_deadline - idle_period / 2
    end

    # When `handle_timeout` must be called, if nothing happens before.
    def timeout(now : Time::Instant) : Time::Instant?
      synchronize do
        return nil if @state.closed?
        return @close_deadline if @state.closing? || @state.draining?

        earliest = @idle_deadline
        if deadline = @handshake_deadline
          earliest = deadline if deadline < earliest
        end
        if deadline = @path_deadline
          earliest = deadline if deadline < earliest
        end
        # what may not be sent is not worth waking up for: more must come first
        return earliest if datagram_limit == 0
        Math.min(earliest, send_time(now) || earliest)
      end
    end

    # When there may be something to send.
    private def send_time(now : Time::Instant) : Time::Instant?
      earliest = loss_timer(now).try(&.[0])
      @spaces.each do |space|
        next if space.discarded?
        earliest = sooner(earliest, space.acks.deadline)
      end
      {@pace_deadline, @challenge_at, keep_alive_at}.each { |time| earliest = sooner(earliest, time) }
      earliest
    end

    private def sooner(one : Time::Instant?, other : Time::Instant?) : Time::Instant?
      one && other ? Math.min(one, other) : one || other
    end

    private def loss_timer(now : Time::Instant) : {Time::Instant, Space, Bool}?
      # a server that may not send cannot probe: the client will
      return nil if datagram_limit == 0
      probe_idle = nil
      if !server? && !handshake_confirmed?
        probe_idle = @spaces[Space::Handshake.value].tx ? Space::Handshake : Space::Initial
      end
      # measured from the last packet sent or acknowledged, not from now
      @recovery.timer(@timer_base, handshake_confirmed?, probe_idle)
    end

    def handle_timeout(now : Time::Instant) : Nil
      synchronize do
        case @state
        when .closed?
          return
        when .closing?, .draining?
          finish if (deadline = @close_deadline) && deadline <= now
          return
        end

        if @idle_deadline <= now
          @close_error ||= ConnectionClosed.new(0_u64, false, false, "idle timeout")
          return finish
        end
        if (deadline = @handshake_deadline) && deadline <= now
          @close_error ||= ConnectionClosed.new(0_u64, false, false, "handshake timeout")
          return finish
        end

        abandon_path(now) if (deadline = @path_deadline) && deadline <= now
        if (time = keep_alive_at) && time <= now
          @spaces[Space::Application.value].probes += 1
        end

        timer = loss_timer(now)
        return unless timer && timer[0] <= now

        _, space_id, loss = timer
        if loss
          @recovery.detect_lost(space_id, now).each do |packet|
            packet.frames.each { |frame| frame_lost(space_id, frame) }
          end
        else
          probe(space_id)
        end
      end
    end

    # The probe timeout fired: send what is oldest again, twice at most,
    # whatever the congestion window says.
    private def probe(space_id : Space) : Nil
      @recovery.on_pto
      space = @spaces[space_id.value]
      return if space.discarded?
      space.probes = 2
      @recovery.oldest_unacked(space_id, 2).each do |packet|
        packet.frames.each { |frame| frame_lost(space_id, frame) }
      end
    end

    # ---------------------------------------------------------------- closing

    # Closes the connection: the peer is told, with CONNECTION_CLOSE, and
    # every stream fails. *application* says whose code it is.
    def close(code : UInt64 = 0_u64, reason : String = "", application : Bool = true, now : Time::Instant = Time.instant) : Nil
      synchronize { close_with(code, reason, frame_type: 0_u64, application: application, now: now) }
      @on_wake.try(&.call)
    end

    private def close_with(code : UInt64, reason : String, *, frame_type : UInt64, application : Bool, now : Time::Instant) : Nil
      return unless open?
      @close_error = ConnectionClosed.new(code, application, false, reason)
      @close_frame = Frame::ConnectionClose.new(code, application ? nil : frame_type, reason.byte_slice(0, 256).scrub)
      @close_pending = true
      @state = State::Closing
      @close_deadline = now + @recovery.pto(Space::Application) * 3
      release
    end

    private def finish : Nil
      @state = State::Closed
      @close_error ||= ConnectionClosed.new(0_u64, false, false)
      @local_cids.each_value { |cid| @on_connection_id.try(&.call(cid, false)) }
      @local_cids.clear
      release
    end

    # Wakes whoever waits on a stream or for one.
    private def release : Nil
      @streams.each_value do |stream|
        stream.notify_readable
        stream.notify_writable
      end
      @accept_signal.close
      @handshake_signal.close
    end
  end
end

require "./connection/path"
require "./connection/streams"
require "./connection/transmit"
