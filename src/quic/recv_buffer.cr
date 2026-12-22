module QUIC
  # The incoming half of a stream, or the CRYPTO data of an encryption level:
  # puts back in order what arrives in any order, any number of times.
  #
  # It holds at most the bytes between what was read and *limit*, the highest
  # offset the peer may send (the caller enforces it), in at most `MAX_GAPS`
  # separate pieces.
  class RecvBuffer
    # A peer that leaves this many holes in its data is not suffering loss.
    MAX_GAPS = 1000

    record Segment, offset : UInt64, data : Bytes do
      def stop : UInt64
        offset + data.size
      end
    end

    # The offset of the next byte to read.
    getter read_offset : UInt64 = 0_u64
    # The highest offset received.
    getter highest : UInt64 = 0_u64
    # The size of the whole stream, once known.
    getter final_size : UInt64?

    @segments = Deque(Segment).new

    # Stores *data*, received at *offset*; *fin* says it ends the stream.
    #
    # Raises `TransportError` (FINAL_SIZE_ERROR) when it contradicts the size
    # of the stream, and PROTOCOL_VIOLATION when the data is too fragmented.
    def receive(offset : UInt64, data : Bytes, fin : Bool = false) : Nil
      stop = offset + data.size

      if final = @final_size
        raise TransportError.final_size_error("data beyond the end of the stream") if stop > final
        raise TransportError.final_size_error("the end of the stream moved") if fin && stop != final
      elsif fin
        raise TransportError.final_size_error("the stream ends before data it already sent") if stop < @highest
        @final_size = stop
      end
      @highest = stop if stop > @highest

      insert(offset, data)
    end

    # The stream was reset at *final_size*: what was not read is dropped.
    def reset(final_size : UInt64) : Nil
      if final = @final_size
        raise TransportError.final_size_error("the end of the stream moved") unless final == final_size
      elsif final_size < @highest
        raise TransportError.final_size_error("the stream ends before data it already sent")
      end
      @final_size = final_size
      @highest = final_size
      @segments.clear
    end

    # Bytes that can be read now.
    def available : Int32
      total = 0
      offset = @read_offset
      @segments.each do |segment|
        break unless segment.offset == offset
        total += segment.data.size
        offset = segment.stop
      end
      total
    end

    # Whether everything up to the end of the stream was read.
    def finished? : Bool
      @final_size == @read_offset
    end

    # Bytes held, readable or not.
    def buffered : Int32
      @segments.sum(&.data.size)
    end

    # Reads into *slice* what is available in order. Returns the count.
    def read(slice : Bytes) : Int32
      count = 0
      while count < slice.size
        segment = @segments.first?
        break unless segment && segment.offset == @read_offset

        size = Math.min(segment.data.size, slice.size - count)
        segment.data[0, size].copy_to(slice + count)
        count += size
        @read_offset += size
        @segments.shift
        @segments.unshift(Segment.new(@read_offset, segment.data + size)) if size < segment.data.size
      end
      count
    end

    private def insert(offset : UInt64, data : Bytes) : Nil
      stop = offset + data.size
      if offset < @read_offset
        return if stop <= @read_offset
        data += (@read_offset - offset).to_i32
        offset = @read_offset
      end
      return if data.empty?

      # the first segment that ends after the new data begins
      index = @segments.bsearch_index { |segment| segment.stop > offset } || @segments.size

      # keep only the parts no segment holds yet
      while offset < stop
        following = @segments[index]?
        if following && following.offset <= offset
          skip = Math.min(following.stop, stop) - offset
          data += skip.to_i32
          offset += skip
          index += 1
          next
        end

        piece_stop = following ? Math.min(stop, following.offset) : stop
        size = (piece_stop - offset).to_i32
        @segments.insert(index, Segment.new(offset, data[0, size].dup))
        index += 1
        data += size
        offset = piece_stop
      end

      raise TransportError.protocol_violation("stream data in more than #{MAX_GAPS} pieces") if @segments.size > MAX_GAPS
    end
  end
end
