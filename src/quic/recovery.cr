module QUIC
  # The three packet number spaces (RFC 9000, section 12.3).
  enum Space
    Initial
    Handshake
    Application

    def level : TLS::Level
      case self
      in .initial?     then TLS::Level::Initial
      in .handshake?   then TLS::Level::Handshake
      in .application? then TLS::Level::Application
      end
    end

    def self.of(level : TLS::Level) : Space
      case level
      in .initial?     then Initial
      in .handshake?   then Handshake
      in .application? then Application
      in .early_data?  then Application
      end
    end
  end

  # Loss detection and congestion control (RFC 9002): which packets were
  # acknowledged or lost, how long to wait before probing, and how much may
  # be in flight (NewReno).
  class Recovery
    INITIAL_RTT           = 333.milliseconds
    GRANULARITY           = 1.millisecond
    PACKET_THRESHOLD      =    3
    MAX_DATAGRAM_SIZE     = 1200
    INITIAL_WINDOW        = 10 * MAX_DATAGRAM_SIZE
    MINIMUM_WINDOW        = 2 * MAX_DATAGRAM_SIZE
    MAXIMUM_WINDOW        = 4 * 1024 * 1024
    PERSISTENT_CONGESTION = 3
    # The probe timeout doubles at most this many times: about a minute at
    # the initial RTT, by which time the idle timeout has closed the connection.
    MAX_PTO_BACKOFF = 8

    # Stream or handshake data a packet carried: the bytes stay in the send
    # buffer, to be sent again if the packet is lost.
    record StreamRange, stream_id : UInt64, offset : UInt64, size : Int32, fin : Bool
    record CryptoRange, offset : UInt64, size : Int32

    alias Sent = Frame | StreamRange | CryptoRange

    class SentPacket
      getter number : UInt64
      getter time : Time::Instant
      getter size : Int32
      getter? ack_eliciting : Bool
      # Counts against the congestion window: ack-eliciting or padded.
      getter? in_flight : Bool
      # What to send again if the packet is lost.
      getter frames : Array(Sent)

      def initialize(@number, @time, @size, @ack_eliciting, @in_flight, @frames)
      end
    end

    private class SpaceState
      # In packet number order: numbers only grow.
      getter sent = Hash(UInt64, SentPacket).new
      property largest_acked : UInt64?
      property loss_time : Time::Instant?
      property last_ack_eliciting : Time::Instant?
      property ack_eliciting_in_flight = 0
    end

    getter latest_rtt : Time::Span = Time::Span.zero
    getter smoothed_rtt : Time::Span = INITIAL_RTT
    getter rttvar : Time::Span = INITIAL_RTT / 2
    getter min_rtt : Time::Span = Time::Span.zero
    getter? rtt_sample : Bool = false

    getter congestion_window : Int32 = INITIAL_WINDOW
    getter slow_start_threshold : Int32 = Int32::MAX
    getter bytes_in_flight : Int32 = 0
    getter pacer = Pacer.new
    @slow_start = SlowStart.new
    getter pto_count : Int32 = 0

    # The peer's max_ack_delay.
    property max_ack_delay : Time::Span = 25.milliseconds

    @spaces : StaticArray(SpaceState, 3)
    @recovery_start : Time::Instant?
    @first_rtt_sample : Time::Instant?

    def initialize
      @spaces = StaticArray(SpaceState, 3).new { SpaceState.new }
    end

    def largest_acked(space : Space) : UInt64?
      @spaces[space.value].largest_acked
    end

    # Whether a packet of *size* bytes fits the congestion window.
    def room?(size : Int32 = MAX_DATAGRAM_SIZE) : Bool
      @bytes_in_flight + size <= @congestion_window
    end

    # When a packet the congestion window allows may leave; nil: now.
    def paced_until(now : Time::Instant) : Time::Instant?
      @pacer.next_departure(now, rate)
    end

    # Bytes a second: somewhat more than a window each round trip, so that it
    # is acknowledgements that hold a sender back, and twice that while the
    # window doubles.
    private def rate : Float64
      gain = @congestion_window < @slow_start_threshold && !@slow_start.conservative? ? 2.0 : 1.25
      gain * @congestion_window / Math.max(@smoothed_rtt, GRANULARITY / 10).total_seconds
    end

    # Forgets what the path taught, as the peer is reached over another
    # (RFC 9000, section 9.4). Returns the packets sent over the old one:
    # whether they arrive says nothing about the new one.
    def reset_path(now : Time::Instant) : Array(SentPacket)
      packets = discard(Space::Application)
      @congestion_window = INITIAL_WINDOW
      @slow_start_threshold = Int32::MAX
      @recovery_start = nil
      @rtt_sample = false
      @first_rtt_sample = nil
      @latest_rtt = @min_rtt = Time::Span.zero
      @smoothed_rtt = INITIAL_RTT
      @rttvar = INITIAL_RTT / 2
      @pacer = Pacer.new
      @slow_start = SlowStart.new
      packets
    end

    def ack_eliciting_in_flight? : Bool
      @spaces.any? { |space| space.ack_eliciting_in_flight > 0 }
    end

    def on_packet_sent(space : Space, packet : SentPacket) : Nil
      state = @spaces[space.value]
      state.sent[packet.number] = packet
      return unless packet.in_flight?

      @bytes_in_flight += packet.size
      @pacer.sent(packet.size, packet.time, rate)
      if packet.ack_eliciting?
        state.last_ack_eliciting = packet.time
        state.ack_eliciting_in_flight += 1
      end
    end

    # Handles an ACK frame. *next_number* is the next packet number this
    # endpoint will use in the space: acknowledging it or a later one is a
    # protocol violation. Returns the packets newly acknowledged and those
    # now deemed lost.
    def on_ack_received(space : Space, ack : Frame::Ack, ack_delay : Time::Span, next_number : UInt64,
                        now : Time::Instant, reset_pto : Bool = true) : {Array(SentPacket), Array(SentPacket)}
      raise TransportError.protocol_violation("acknowledgement of a packet that was not sent", 0x02_u64) if ack.largest >= next_number

      state = @spaces[space.value]
      acked = [] of SentPacket
      state.sent.each_value do |packet|
        break if packet.number > ack.largest
        acked << packet if acknowledges?(ack, packet.number)
      end
      return {acked, [] of SentPacket} if acked.empty?

      previous = state.largest_acked
      state.largest_acked = ack.largest if previous.nil? || ack.largest > previous

      newest = acked.last
      if newest.number == ack.largest && acked.any?(&.ack_eliciting?)
        update_rtt(now - newest.time, ack_delay, space, now)
        # only the first time: later there is a threshold to stop at
        if space.application? && @slow_start_threshold == Int32::MAX && @slow_start.sample(@latest_rtt, ack.largest, next_number)
          @slow_start_threshold = @congestion_window
        end
      end

      grow = window_used?
      acked.each do |packet|
        state.sent.delete(packet.number)
        on_packet_acked(state, packet, grow)
      end

      lost = detect_lost(space, now)
      @pto_count = 0 if reset_pto
      {acked, lost}
    end

    private def acknowledges?(ack : Frame::Ack, number : UInt64) : Bool
      # ranges go from the highest down
      ack.ranges.each do |(first, last)|
        return false if number > last
        return true if number >= first
      end
      false
    end

    private def update_rtt(sample : Time::Span, ack_delay : Time::Span, space : Space, now : Time::Instant) : Nil
      @latest_rtt = sample

      unless @rtt_sample
        @rtt_sample = true
        @first_rtt_sample = now
        @min_rtt = sample
        @smoothed_rtt = sample
        @rttvar = sample / 2
        return
      end

      @min_rtt = sample if sample < @min_rtt
      ack_delay = Math.min(ack_delay, @max_ack_delay) if space.application?
      adjusted = sample
      adjusted -= ack_delay if sample >= @min_rtt + ack_delay

      difference = (@smoothed_rtt - adjusted).abs
      @rttvar = @rttvar * 0.75 + difference * 0.25
      @smoothed_rtt = @smoothed_rtt * 0.875 + adjusted * 0.125
    end

    # Whether the window is what held the sender back. One that is not used
    # was not tested either, and must not grow (RFC 9002, section 7.8).
    private def window_used? : Bool
      return @bytes_in_flight >= @congestion_window // 2 if @congestion_window < @slow_start_threshold
      # pacing keeps some of it back
      @bytes_in_flight >= Math.max(@congestion_window // 2, @congestion_window // 4 * 3 - Pacer::BURST)
    end

    private def on_packet_acked(state : SpaceState, packet : SentPacket, grow : Bool) : Nil
      return unless packet.in_flight?
      remove_from_flight(state, packet)
      return unless grow

      # no growth for packets sent before the last congestion event
      if start = @recovery_start
        return if packet.time <= start
      end

      if @congestion_window < @slow_start_threshold
        @congestion_window += @slow_start.conservative? ? packet.size // 4 : packet.size
      else
        @congestion_window += Math.max(1, MAX_DATAGRAM_SIZE * packet.size // @congestion_window)
      end
      @congestion_window = Math.min(@congestion_window, MAXIMUM_WINDOW)
    end

    private def remove_from_flight(state : SpaceState, packet : SentPacket) : Nil
      @bytes_in_flight = Math.max(0, @bytes_in_flight - packet.size)
      state.ack_eliciting_in_flight -= 1 if packet.ack_eliciting?
    end

    # The packets of *space* that count as lost at *now*: sent long enough
    # before an acknowledged one, in time or in number.
    def detect_lost(space : Space, now : Time::Instant) : Array(SentPacket)
      state = @spaces[space.value]
      state.loss_time = nil
      lost = [] of SentPacket
      largest_acked = state.largest_acked || return lost

      delay = Math.max(Math.max(@latest_rtt, @smoothed_rtt) * 1.125, GRANULARITY)

      state.sent.each_value do |packet|
        break if packet.number > largest_acked

        if packet.time + delay <= now || largest_acked >= packet.number + PACKET_THRESHOLD
          lost << packet
        else
          time = packet.time + delay
          current = state.loss_time
          state.loss_time = time if current.nil? || time < current
        end
      end

      lost.each do |packet|
        state.sent.delete(packet.number)
        remove_from_flight(state, packet) if packet.in_flight?
      end
      on_congestion(lost, now) if lost.any?(&.in_flight?)
      lost
    end

    private def on_congestion(lost : Array(SentPacket), now : Time::Instant) : Nil
      newest = lost.select(&.in_flight?).max_of(&.time)
      start = @recovery_start

      if start.nil? || newest > start
        @recovery_start = now
        @slow_start_threshold = Math.max(@congestion_window // 2, MINIMUM_WINDOW)
        @congestion_window = @slow_start_threshold
      end

      if persistent_congestion?(lost)
        @congestion_window = MINIMUM_WINDOW
        @recovery_start = nil
      end
    end

    # Whether the lost packets span more than three probe timeouts, with
    # nothing acknowledged in between: they were removed from the sent
    # packets together, so nothing was.
    private def persistent_congestion?(lost : Array(SentPacket)) : Bool
      first_sample = @first_rtt_sample || return false
      eliciting = lost.select { |packet| packet.ack_eliciting? && packet.time > first_sample }
      return false if eliciting.size < 2
      return false unless eliciting.last.number - eliciting.first.number == (lost.last.number - lost.first.number) &&
                          lost.size.to_u64 == lost.last.number - lost.first.number + 1

      duration = (@smoothed_rtt + Math.max(@rttvar * 4, GRANULARITY) + @max_ack_delay) * PERSISTENT_CONGESTION
      eliciting.last.time - eliciting.first.time > duration
    end

    # The probe timeout before any backoff.
    def pto(space : Space) : Time::Span
      duration = @smoothed_rtt + Math.max(@rttvar * 4, GRANULARITY)
      duration += @max_ack_delay if space.application?
      duration
    end

    # When the loss detection timer fires, if it is armed, and for which
    # space. *handshake_confirmed* gates the application space; *probe_idle*
    # is for a client that must keep probing with nothing in flight, until
    # the server has validated its address.
    def timer(now : Time::Instant, handshake_confirmed : Bool, probe_idle : Space? = nil) : {Time::Instant, Space, Bool}?
      earliest = nil
      Space.each do |space|
        if time = @spaces[space.value].loss_time
          earliest = {time, space, true} if earliest.nil? || time < earliest[0]
        end
      end
      return earliest if earliest

      backoff = 1 << Math.min(@pto_count, MAX_PTO_BACKOFF)

      unless ack_eliciting_in_flight?
        return nil unless probe_idle
        return {now + pto(probe_idle) * backoff, probe_idle, false}
      end

      Space.each do |space|
        state = @spaces[space.value]
        next if state.ack_eliciting_in_flight == 0
        next if space.application? && !handshake_confirmed
        last = state.last_ack_eliciting || next
        time = last + pto(space) * backoff
        earliest = {time, space, false} if earliest.nil? || time < earliest[0]
      end
      earliest
    end

    # The probe timeout fired: the next one waits twice as long.
    def on_pto : Nil
      @pto_count += 1
    end

    def reset_pto : Nil
      @pto_count = 0
    end

    # The oldest packets in flight of *space*, to send again as a probe.
    def oldest_unacked(space : Space, count : Int32) : Array(SentPacket)
      result = [] of SentPacket
      @spaces[space.value].sent.each_value do |packet|
        break if result.size >= count
        result << packet if packet.ack_eliciting?
      end
      result
    end

    # Forgets a space whose keys were discarded. Returns what was in flight.
    def discard(space : Space) : Array(SentPacket)
      state = @spaces[space.value]
      packets = state.sent.values
      packets.each { |packet| remove_from_flight(state, packet) if packet.in_flight? }
      state.sent.clear
      state.loss_time = nil
      state.last_ack_eliciting = nil
      state.ack_eliciting_in_flight = 0
      @pto_count = 0
      packets
    end

    def in_flight(space : Space) : Int32
      @spaces[space.value].sent.size
    end
  end
end
