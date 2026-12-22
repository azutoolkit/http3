module QUIC
  # The outgoing half of a stream, or the CRYPTO data of an encryption level:
  # the bytes not yet acknowledged, which parts must be (re)sent, and whether
  # the end was sent and acknowledged.
  class SendBuffer
    # The offset of the first byte still held: everything before it was
    # acknowledged.
    getter base : UInt64 = 0_u64
    # The offset after the last byte ever sent.
    getter sent : UInt64 = 0_u64
    getter? finished : Bool = false

    @data : Bytes = Bytes.empty
    @size : Int32 = 0
    @pending = RangeSet.new
    @acked = RangeSet.new
    @fin_pending = false
    @fin_acked = false

    # The offset after the last byte written by the application.
    def written : UInt64
      @base + @size
    end

    # Bytes held: unacknowledged, sent or not.
    def buffered : Int32
      @size
    end

    # Bytes never sent.
    def unsent : Int32
      (written - @sent).to_i32
    end

    def write(bytes : Bytes) : Nil
      raise ArgumentError.new("write after the end of the stream") if @finished
      return if bytes.empty?
      reserve(@size + bytes.size)
      bytes.copy_to(@data + @size)
      @pending.add(written, written + bytes.size)
      @size += bytes.size
    end

    # Ends the stream after what was written.
    def finish : Nil
      return if @finished
      @finished = true
      @fin_pending = true
    end

    # Whether something waits to be sent, new or again. New data needs room
    # in the flow control window, *limit*; lost data and the end do not.
    def pending?(limit : UInt64 = UInt64::MAX) : Bool
      if range = @pending.first?
        return true if range.first < @sent || range.first < limit
      end
      @fin_pending && @pending.empty?
    end

    # Whether only flow control keeps data from being sent.
    def blocked?(limit : UInt64) : Bool
      range = @pending.first?
      !range.nil? && range.first >= @sent && range.first >= limit
    end

    # Takes up to *max* bytes to send: their offset, the bytes (a view, valid
    # until the next call that changes the buffer) and whether they end the
    # stream. New data stops at *limit*. Nil when there is nothing to send.
    def take(max : Int32, limit : UInt64 = UInt64::MAX) : {UInt64, Bytes, Bool}?
      range = @pending.first?

      unless range
        return nil unless @fin_pending
        @fin_pending = false
        return {written, Bytes.empty, true}
      end

      first = range.first
      stop = Math.min(range.stop, first + max.to_u64)
      # what was sent before may be sent again whatever the window says
      stop = Math.min(stop, Math.max(limit, Math.min(@sent, range.stop))) if stop > @sent
      return nil if stop <= first

      @pending.remove(first, stop)
      @sent = stop if stop > @sent
      fin = @fin_pending && stop == written
      @fin_pending = false if fin
      {first, @data[(first - @base).to_i32, (stop - first).to_i32], fin}
    end

    # The peer acknowledged [offset, offset + size), and the end when *fin*.
    def acked(offset : UInt64, size : Int, fin : Bool) : Nil
      @fin_acked = true if fin && @finished
      stop = Math.min(offset + size, written)
      return if stop <= @base || offset >= stop

      @acked.add(Math.max(offset, @base), stop)
      @pending.remove(offset, stop)

      if (range = @acked.first?) && range.first == @base
        drop = (range.stop - @base).to_i32
        @data = @data + drop
        @size -= drop
        @base = range.stop
        @acked.remove_below(@base)
      end
    end

    # A packet that carried [offset, offset + size), and the end when *fin*,
    # was lost: what was not acknowledged since is sent again.
    def lost(offset : UInt64, size : Int, fin : Bool) : Nil
      @fin_pending = true if fin && @finished && !@fin_acked
      first = Math.max(offset, @base)
      stop = Math.min(offset + size, written)
      return if first >= stop

      @pending.add(first, stop)
      @acked.each { |range| @pending.remove(range.first, range.stop) }
    end

    # Whether everything, the end included, was acknowledged.
    def complete? : Bool
      @finished && @fin_acked && @size == 0
    end

    # Whether everything, the end included, was sent, and nothing was lost.
    def sent_all? : Bool
      @finished && !@fin_pending && @pending.empty?
    end

    # Whether everything written was acknowledged.
    def flushed? : Bool
      @size == 0
    end

    private def reserve(size : Int32) : Nil
      return if size <= @data.size
      capacity = Math.max(size, Math.max(@size * 2, 256))
      data = Bytes.new(capacity)
      @data[0, @size].copy_to(data)
      @data = data
    end
  end
end
