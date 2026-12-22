module QUIC
  # Ends slow start when the round trip grows, before the queue that makes it
  # grow overflows (HyStart++, RFC 9406): a window that doubles until a packet
  # is lost loses hundreds.
  # :nodoc:
  class SlowStart
    # How much longer the round trip must be: an eighth, within these.
    MIN_THRESHOLD = 4.milliseconds
    MAX_THRESHOLD = 16.milliseconds
    # Samples that tell about a round.
    SAMPLES = 8
    # Rounds of slower growth, to be sure, before slow start ends.
    CONSERVATIVE_ROUNDS = 5

    # Whether the window should grow at a quarter of the speed.
    getter? conservative : Bool = false

    # The round ends when this packet is acknowledged.
    @round_end = 0_u64
    @samples = 0
    @fastest : Time::Span?
    @fastest_before : Time::Span?
    @baseline = Time::Span.zero
    @rounds = 0

    # Counts a round trip of *rtt*, measured on packet *largest* while
    # *next_number* is the next to be sent. True once slow start must end.
    def sample(rtt : Time::Span, largest : UInt64, next_number : UInt64) : Bool
      if largest >= @round_end
        next_round(next_number)
        return true if conservative? && (@rounds += 1) >= CONSERVATIVE_ROUNDS
      end

      fastest = @fastest = @fastest.try { |current| Math.min(current, rtt) } || rtt
      @samples += 1
      compare(fastest) if @samples >= SAMPLES
      false
    end

    private def next_round(next_number : UInt64) : Nil
      @round_end = next_number
      @fastest_before = @fastest
      @fastest = nil
      @samples = 0
    end

    private def compare(fastest : Time::Span) : Nil
      if conservative?
        # it was a passing delay
        @conservative = false if fastest < @baseline
      elsif before = @fastest_before
        return if fastest < before + (before / 8).clamp(MIN_THRESHOLD, MAX_THRESHOLD)
        @conservative = true
        @baseline = fastest
        @rounds = 0
      end
    end
  end
end
