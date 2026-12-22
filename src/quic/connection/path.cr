module QUIC
  # Where the peer is. Its address may change without its knowledge, when a NAT
  # on the way forgets it: the connection follows, and checks that the peer
  # receives at the new address (RFC 9000, sections 8.2 and 9).
  class Connection
    # A packet of fewer bytes carries nothing of use.
    private MIN_DATAGRAM = 64
    # The bytes of a PATH_CHALLENGE or PATH_RESPONSE frame.
    private PATH_FRAME = 9

    # Where the datagram `transmit` gave last goes.
    getter destination : Socket::IPAddress?

    # The address packets go to, and the last one that was checked, while the
    # former is not.
    @peer : Socket::IPAddress?
    @fallback : Socket::IPAddress?
    # The address of the datagram being received, when it is not `@peer`.
    @elsewhere : Socket::IPAddress?
    # Whether the packet being received only probes a path.
    @probing = false

    # Data to send back, and where to when that is not `@peer`.
    @path_response : {Bytes, Socket::IPAddress?}?
    @path_response_size = 0

    # The challenges sent to `@peer`, and whether in a datagram of full size.
    @challenges = [] of {Bytes, Bool}
    @challenge_at : Time::Instant?
    @challenge_fallback = false
    @path_deadline : Time::Instant?

    # Where the peer is when the connection begins.
    def remote_address=(address : Socket::IPAddress?) : Nil
      synchronize { @remote_address = @peer = address }
    end

    private def arrived(size : Int32, now : Time::Instant) : Nil
      @bytes_received += size
      # there may be room for a challenge now
      @challenge_at = now if @path_deadline && @challenges.empty?
    end

    # What may be sent in one datagram. An address that is not validated gets
    # three times what it sent, at most (RFC 9000, section 8.1). In the
    # handshake, whole datagrams only, to keep this simple.
    private def datagram_limit : Int32
      return MAX_DATAGRAM_SIZE if @address_validated
      allowed = @bytes_received * 3
      return 0 if allowed <= @bytes_sent
      left = Math.min(allowed - @bytes_sent, MAX_DATAGRAM_SIZE.to_u64).to_i32
      return left if left == MAX_DATAGRAM_SIZE
      handshake_confirmed? && left >= MIN_DATAGRAM ? left : 0
    end

    # The newest packet came from *address*: the peer is there now, or someone
    # wants this endpoint to think so.
    private def follow(address : Socket::IPAddress, size : Int32, now : Time::Instant) : Nil
      before = @peer
      if address == @fallback
        @address_validated = true
        @fallback = nil
        forget_challenges
      else
        if @address_validated
          @fallback = before
          # a peer that is still there answers, and brings the connection back
          # (RFC 9000, section 9.3.3)
          @challenge_fallback = true
        end
        @address_validated = false
        @bytes_received = size.to_u64
        @bytes_sent = 0_u64
        forget_challenges
        @challenge_at = now
        @path_deadline = now + Math.max(@recovery.pto(Space::Application), Recovery::INITIAL_RTT * 3) * 3
      end
      move(before, address, now)
    end

    private def move(before : Socket::IPAddress?, address : Socket::IPAddress?, now : Time::Instant) : Nil
      @peer = address
      # only the port changed: a NAT did it, and the path is the same
      return if before.try(&.address) == address.try(&.address)
      @recovery.reset_path(now).each do |packet|
        packet.frames.each { |frame| frame_lost(Space::Application, frame) }
      end
      @timer_base = now
    end

    private def forget_challenges : Nil
      @challenges.clear
      @challenge_at = nil
      @path_deadline = nil
    end

    private def receive_path_response(data : Bytes, now : Time::Instant) : Nil
      challenge = @challenges.find { |(sent, _)| sent == data } || return
      @address_validated = true
      @remote_address = @peer
      if challenge[1]
        @fallback = nil
        forget_challenges
      else
        # the peer is there, but nothing shows yet that a full datagram gets
        # to it (RFC 9000, section 8.2.1)
        @challenges.clear
        @challenge_at = now
      end
    end

    # The new address did not answer: back to the last that did.
    private def abandon_path(now : Time::Instant) : Nil
      forget_challenges
      address = @fallback || return
      before = @peer
      @fallback = nil
      @address_validated = true
      @remote_address = address
      move(before, address, now)
    end

    # The next datagram that checks a path or answers such a check.
    private def transmit_path(now : Time::Instant) : Bytes?
      return nil unless handshake_confirmed?

      if response = @path_response
        @path_response = nil
        data, address = response
        # an address nobody checked gets no more than it sent
        limit = address ? Math.min(@path_response_size, MAX_DATAGRAM_SIZE) : datagram_limit
        if limit >= path_datagram_size
          return path_datagram(Frame::PathResponse.new(data), limit, address || @peer, now)
        end
      end

      if @challenge_fallback
        @challenge_fallback = false
        if address = @fallback
          return path_datagram(Frame::PathChallenge.new(Random::Secure.random_bytes(8)), MAX_DATAGRAM_SIZE, address, now)
        end
      end

      return nil unless (time = @challenge_at) && time <= now
      limit = datagram_limit
      if limit == 0
        # until more comes from there
        @challenge_at = nil
        return nil
      end
      @challenge_at = now + @recovery.pto(Space::Application) * (1 << Math.min(@challenges.size, 10))
      data = Random::Secure.random_bytes(8)
      @challenges << {data, limit == MAX_DATAGRAM_SIZE}
      path_datagram(Frame::PathChallenge.new(data), limit, @peer, now)
    end

    # The least a datagram with such a frame takes.
    private def path_datagram_size : Int32
      number = @spaces[Space::Application.value].next_number
      header_size(Space::Application, Packet.number_size(number, @recovery.largest_acked(Space::Application))) + PATH_FRAME + Crypto::TAG_SIZE
    end

    # A datagram of *size* bytes with one frame and padding.
    private def path_datagram(frame : Frame, size : Int32, address : Socket::IPAddress?, now : Time::Instant) : Bytes
      space = @spaces[Space::Application.value]
      number = space.next_number
      number_size = Packet.number_size(number, @recovery.largest_acked(Space::Application))
      room = size - header_size(Space::Application, number_size) - Crypto::TAG_SIZE
      payload = Bytes.new(Math.max(room, PATH_FRAME))
      frame.to_slice.copy_to(payload)

      datagram = seal(Space::Application, number, number_size, payload)
      number_sent(space, number)
      # it says nothing about the path that carries the data, and is never sent
      # again: neither in flight nor worth a round trip sample
      @recovery.on_packet_sent(Space::Application, Recovery::SentPacket.new(number, now, datagram.size, false, false, [] of Recovery::Sent))
      @bytes_sent += datagram.size if address == @peer
      @destination = address
      datagram
    end

    private def number_sent(space : PacketSpace, number : UInt64) : Nil
      space.next_number = number + 1
      return unless space.same?(@spaces[Space::Application.value])
      @phase_first_sent ||= number
      @phase_sent += 1
    end
  end
end
