module QUIC
  class Connection
    # A packet being put together.
    private class Outgoing
      getter space : Space
      getter number : UInt64
      getter number_size : Int32
      getter payload : IO::Memory
      getter sent = [] of Recovery::Sent
      property? ack_eliciting = false

      def initialize(@space, @number, @number_size, capacity : Int32)
        @payload = IO::Memory.new(capacity)
      end
    end

    # A packet smaller than this is not worth adding to a datagram.
    private MIN_PAYLOAD = 24

    # The next datagram to send, nil when there is nothing to send now.
    def transmit(now : Time::Instant) : Bytes?
      synchronize do
        case @state
        when .closed?, .draining? then nil
        when .closing?            then transmit_close
        else                           transmit_packets(now)
        end
      end
    end

    private def transmit_packets(now : Time::Instant) : Bytes?
      # an address that is not validated gets three times what it sent, at
      # most (RFC 9000, section 8.1): whole datagrams only, to keep this simple
      return nil if amplification_blocked?
      maybe_update_keys

      packets = [] of Outgoing
      used = 0
      Space.each do |id|
        space = @spaces[id.value]
        next if space.discarded? || space.tx.nil?
        next if id.application? && !handshake_complete?

        number_size = Packet.number_size(space.next_number, @recovery.largest_acked(id))
        overhead = header_size(id, number_size) + Crypto::TAG_SIZE
        room = MAX_DATAGRAM_SIZE - used - overhead
        next if room < MIN_PAYLOAD

        packet = build_packet(id, space, number_size, room, now) || next
        packets << packet
        used += overhead + packet.payload.pos
      end
      return nil if packets.empty?

      # datagrams with Initial packets are padded: a client's always, a
      # server's when they elicit an acknowledgement (RFC 9000, section 14.1)
      padded = packets.any? { |packet| packet.space.initial? && (!server? || packet.ack_eliciting?) }
      if padded && used < MAX_DATAGRAM_SIZE
        last = packets.last.payload
        (MAX_DATAGRAM_SIZE - used).times { last.write_byte(0_u8) }
      end

      datagram = IO::Memory.new(MAX_DATAGRAM_SIZE)
      eliciting = false
      packets.each do |packet|
        bytes = seal(packet.space, packet.number, packet.number_size, packet.payload.to_slice)
        datagram.write(bytes)
        eliciting ||= packet.ack_eliciting?
        in_flight = packet.ack_eliciting? || (padded && packet == packets.last)
        @recovery.on_packet_sent(packet.space, Recovery::SentPacket.new(packet.number, now, bytes.size,
          packet.ack_eliciting?, in_flight, packet.sent))
      end

      @bytes_sent += datagram.pos
      @timer_base = now
      if eliciting && !@sent_since_receive
        @sent_since_receive = true
        @idle_deadline = now + idle_period
      end
      # a client is done with Initial packets once it sends Handshake ones
      discard_space(Space::Initial) if !server? && packets.any?(&.space.handshake?)
      datagram.to_slice
    end

    private def header_size(id : Space, number_size : Int32) : Int32
      return 1 + @dcid.size + number_size if id.application?
      size = 1 + 4 + 1 + @dcid.size + 1 + @scid.size + 2 + number_size
      size += VarInt.size(@token.size) + @token.size if id.initial?
      size
    end

    private def seal(id : Space, number : UInt64, number_size : Int32, payload : Bytes) : Bytes
      keys = @spaces[id.value].tx.not_nil!
      # the header protection sample needs four bytes of number and payload
      if number_size + payload.size < Packet::SAMPLE_OFFSET
        padded = Bytes.new(Packet::SAMPLE_OFFSET - number_size)
        payload.copy_to(padded)
        payload = padded
      end

      header = IO::Memory.new(64)
      if id.application?
        Packet.write_short(header, @dcid, number_size, key_phase: @key_phase)
      else
        type = id.initial? ? Packet::Type::Initial : Packet::Type::Handshake
        Packet.write_long(header, type, @dcid, @scid, number_size, token: id.initial? ? @token : Bytes.empty)
        VarInt.write(header, number_size + payload.size + Crypto::TAG_SIZE, size: 2)
      end
      Packet.write_number(header, number, number_size)
      Packet.protect(keys, header.to_slice, number, number_size, payload)
    end

    private def build_packet(id : Space, space : PacketSpace, number_size : Int32, room : Int32, now : Time::Instant) : Outgoing?
      packet = Outgoing.new(id, space.next_number, number_size, room)
      payload = packet.payload

      ack = nil
      if space.acks.deadline && (ack = space.acks.frame(now))
        ack = fit_ack(ack, room)
        ack.encode(payload)
      end
      acknowledging = payload.pos > 0

      # a probe goes out whatever the congestion window says
      if @recovery.room? || space.probes > 0
        write_crypto(packet, space, room)
        write_application(packet, room) if id.application?
      end

      if space.probes > 0 && !packet.ack_eliciting? && room - payload.pos >= 1
        Frame::Ping.new.encode(payload)
        packet.ack_eliciting = true
      end

      # an acknowledgement alone waits until it is due
      return nil unless packet.ack_eliciting? || (acknowledging && space.acks.due?(now))

      if ack
        packet.sent << ack
        space.acks.sent
      end
      space.probes -= 1 if packet.ack_eliciting? && space.probes > 0
      space.next_number += 1
      if id.application?
        @phase_first_sent ||= packet.number
        @phase_sent += 1
      end
      packet
    end

    # Drops the oldest ranges of an ACK frame until it fits half the packet.
    private def fit_ack(ack : Frame::Ack, room : Int32) : Frame::Ack
      ranges = ack.ranges
      while ranges.size > 1 && Frame::Ack.new(ranges, ack.delay).to_slice.size > room // 2
        ranges = ranges[0, ranges.size // 2]
      end
      ranges.same?(ack.ranges) ? ack : Frame::Ack.new(ranges, ack.delay)
    end

    private def write_crypto(packet : Outgoing, space : PacketSpace, room : Int32) : Nil
      buffer = space.crypto_send
      payload = packet.payload
      while buffer.pending?
        left = room - payload.pos
        max = left - Frame::Crypto.overhead(buffer.written, left)
        break if max < 1
        offset, data, _ = buffer.take(max) || break
        Frame::Crypto.new(offset, data).encode(payload)
        packet.sent << Recovery::CryptoRange.new(offset, data.size)
        packet.ack_eliciting = true
      end
    end

    private def write_application(packet : Outgoing, room : Int32) : Nil
      payload = packet.payload

      if @handshake_done_pending && write_frame(packet, Frame::HandshakeDone.new, room)
        @handshake_done_pending = false
      end

      if (response = @path_response) && room - payload.pos >= 9
        Frame::PathResponse.new(response).encode(payload)
        packet.ack_eliciting = true
        @path_response = nil
      end

      if @max_data_dirty && write_frame(packet, Frame::MaxData.new(@recv_max_data), room)
        @max_data_dirty = false
      end
      if @max_streams_bidi_dirty && write_frame(packet, Frame::MaxStreams.new(true, @max_peer_bidi), room)
        @max_streams_bidi_dirty = false
      end
      if @max_streams_uni_dirty && write_frame(packet, Frame::MaxStreams.new(false, @max_peer_uni), room)
        @max_streams_uni_dirty = false
      end

      while stream = @dirty.first?
        if stream.removed? || stream.recv.try(&.final_size)
          stream.limit_dirty = false
          @dirty.shift
          next
        end
        break unless write_frame(packet, Frame::MaxStreamData.new(stream.id, stream.recv_limit), room)
        stream.limit_dirty = false
        @dirty.shift
      end

      while frame = @control.first?
        break unless write_frame(packet, frame, room)
        @control.shift
      end

      write_streams(packet, room)
    end

    # Writes a frame that is sent again if lost. Returns false when the
    # packet has no room for it.
    private def write_frame(packet : Outgoing, frame : Frame, room : Int32) : Bool
      bytes = frame.to_slice
      return false if bytes.size > room - packet.payload.pos
      packet.payload.write(bytes)
      packet.sent << frame
      packet.ack_eliciting = true
      true
    end

    private def write_streams(packet : Outgoing, room : Int32) : Nil
      payload = packet.payload

      @sendable.size.times do
        stream = @sendable.first? || break
        send = stream.send
        if send.nil? || stream.reset_sent || stream.removed?
          dequeue
          next
        end

        # new data must fit the stream's window and the connection's
        limit = Math.min(stream.send_limit, send.sent + (@send_max_data - @sent_data))
        unless send.pending?(limit)
          dequeue
          @blocked << stream if send.blocked?(limit)
          next
        end

        left = room - payload.pos
        max = left - Frame::Stream.overhead(stream.id, send.written, left)
        break if max < 1

        before = send.sent
        chunk = send.take(max, limit)
        dequeue
        next unless chunk

        offset, data, fin = chunk
        @sent_data += send.sent - before
        Frame::Stream.new(stream.id, offset, data, fin).encode(payload)
        packet.sent << Recovery::StreamRange.new(stream.id, offset, data.size, fin)
        packet.ack_eliciting = true

        # back of the line: streams take turns
        if send.pending?(Math.min(stream.send_limit, send.sent + (@send_max_data - @sent_data)))
          enqueue(stream)
        elsif send.blocked?(Math.min(stream.send_limit, send.sent + (@send_max_data - @sent_data)))
          @blocked << stream
        end
      end
    end

    private def dequeue : Nil
      @sendable.shift.queued = false
    end

    # Changes the 1-RTT keys before the AEAD's limit on packets per key.
    private def maybe_update_keys : Nil
      return unless handshake_confirmed? && @phase_acked && @phase_sent >= KEY_UPDATE_AFTER
      update_keys(nil)
    end

    # Starts a key update now. For tests.
    # :nodoc:
    def update_keys! : Bool
      synchronize do
        return false unless handshake_confirmed? && @phase_acked
        update_keys(nil)
        true
      end
    end

    # The datagram that tells the peer the connection is closed, at every
    # encryption level the peer may be able to read.
    private def transmit_close : Bytes?
      return nil unless @close_pending
      @close_pending = false
      return nil if amplification_blocked?
      frame = @close_frame || return nil

      datagram = IO::Memory.new(MAX_DATAGRAM_SIZE)
      spaces = handshake_confirmed? ? [Space::Application] : Space.values
      initial = false
      spaces.each do |id|
        space = @spaces[id.value]
        next if space.discarded? || space.tx.nil?
        next if id.application? && !handshake_complete?

        # an application's code and reason do not travel before the
        # handshake is done (RFC 9000, section 10.2.3)
        sent = frame
        if !id.application? && frame.application?
          sent = Frame::ConnectionClose.new(TransportError::Code::APPLICATION_ERROR.value, 0_u64, "")
        end
        payload = sent.to_slice
        initial ||= id.initial?
        if id == spaces.last && initial && !server?
          padded = Bytes.new(Math.max(payload.size, MAX_DATAGRAM_SIZE - datagram.pos - header_size(id, 4) - Crypto::TAG_SIZE))
          payload.copy_to(padded)
          payload = padded
        end
        datagram.write(seal(id, space.next_number, 4, payload))
        space.next_number += 1
      end

      return nil if datagram.pos == 0
      @bytes_sent += datagram.pos
      datagram.to_slice
    end
  end
end
