module QUIC
  # The packets received in one packet number space, and when to acknowledge
  # them (RFC 9000, section 13.2).
  class AckTracker
    # Ranges reported in an ACK frame, and remembered: the lowest are dropped.
    MAX_RANGES = 32

    getter largest : UInt64?
    # When an acknowledgement must be sent at the latest.
    getter deadline : Time::Instant?

    @received = RangeSet.new
    @largest_time : Time::Instant?
    @unacked_eliciting = 0
    # Below this, every number counts as received: the ranges were dropped.
    @floor = 0_u64

    # Whether *number* was received before, or is too old to tell.
    def duplicate?(number : UInt64) : Bool
      number < @floor || @received.includes?(number)
    end

    # Records a packet. *delay* is how long an acknowledgement may wait; nil
    # acknowledges at once.
    def received(number : UInt64, ack_eliciting : Bool, now : Time::Instant, delay : Time::Span?) : Nil
      largest = @largest
      out_of_order = !largest.nil? && number != largest + 1

      @received.add(number, number + 1)
      if @received.size > MAX_RANGES
        @received.keep_last(MAX_RANGES)
        @floor = @received.first?.try(&.first) || @floor
      end

      if largest.nil? || number > largest
        @largest = number
        @largest_time = now
      end

      return unless ack_eliciting
      @unacked_eliciting += 1

      # at once for every second packet and for anything that shows loss or
      # reordering; otherwise within the delay
      at = delay.nil? || @unacked_eliciting >= 2 || out_of_order ? now : now + delay
      current = @deadline
      @deadline = at if current.nil? || at < current
    end

    # Whether there is anything to acknowledge.
    def any? : Bool
      !@received.empty?
    end

    def due?(now : Time::Instant) : Bool
      deadline = @deadline
      !deadline.nil? && deadline <= now
    end

    # The ACK frame to send at *now*. *exponent* is this endpoint's
    # ack_delay_exponent.
    def frame(now : Time::Instant, exponent : Int32 = 3) : Frame::Ack?
      return nil if @received.empty?

      ranges = Array({UInt64, UInt64}).new(@received.size)
      @received.ranges.reverse_each { |range| ranges << {range.first, range.stop - 1} }
      delay = (@largest_time.try { |time| (now - time).total_microseconds.to_u64 } || 0_u64) >> exponent
      Frame::Ack.new(ranges, delay)
    end

    # An acknowledgement was sent.
    def sent : Nil
      @deadline = nil
      @unacked_eliciting = 0
    end

    # The peer acknowledged an ACK frame that reported up to *largest*: there
    # is no need to report anything below it again.
    def acknowledged(largest : UInt64) : Nil
      return if largest < @floor
      @received.remove_below(largest)
      @floor = largest
    end
  end
end
