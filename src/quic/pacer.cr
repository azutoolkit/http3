module QUIC
  # Spreads packets over the round trip (RFC 9002, section 7.7): a window sent
  # at once overflows the first short queue on its way.
  # :nodoc:
  class Pacer
    # Bytes that may leave together after a pause.
    BURST = 10 * 1200
    # Timers are not finer than this: what is due sooner leaves now.
    PRECISION = 1.millisecond

    # When everything sent so far has left, at the rate of the time.
    @free_at : Time::Instant?

    # Counts *size* bytes sent at *now*. *rate* is in bytes a second.
    def sent(size : Int32, now : Time::Instant, rate : Float64) : Nil
      # what was not used before is worth a burst, no more
      earliest = now - (BURST / rate).seconds
      start = @free_at.try { |time| Math.max(time, earliest) } || earliest
      @free_at = start + (size / rate).seconds
    end

    # When the next packet may leave; nil: now.
    def next_departure(now : Time::Instant, rate : Float64) : Time::Instant?
      free_at = @free_at || return nil
      free_at > now + PRECISION ? free_at : nil
    end
  end
end
