module QUIC
  # A set of integers kept as sorted, disjoint, non-adjacent half-open ranges.
  # Used for packet numbers received, and for the parts of a stream that were
  # sent, acknowledged or received.
  class RangeSet
    record Range, first : UInt64, stop : UInt64 do
      def size : UInt64
        stop - first
      end
    end

    getter ranges : Array(Range) = [] of Range

    def empty? : Bool
      @ranges.empty?
    end

    def size : Int32
      @ranges.size
    end

    def first? : Range?
      @ranges.first?
    end

    def last? : Range?
      @ranges.last?
    end

    def clear : Nil
      @ranges.clear
    end

    def includes?(value : UInt64) : Bool
      index = @ranges.bsearch_index { |range| range.stop > value }
      !index.nil? && @ranges[index].first <= value
    end

    # Whether every integer of [first, stop) is in the set.
    def covers?(first : UInt64, stop : UInt64) : Bool
      return true if first >= stop
      index = @ranges.bsearch_index { |range| range.stop > first }
      !index.nil? && @ranges[index].first <= first && @ranges[index].stop >= stop
    end

    # Adds [first, stop). Returns whether anything of it was new.
    def add(first : UInt64, stop : UInt64) : Bool
      return false if first >= stop

      # the first range that touches or follows [first, stop)
      index = @ranges.bsearch_index { |range| range.stop >= first } || @ranges.size
      if index < @ranges.size && @ranges[index].first <= first && @ranges[index].stop >= stop
        return false
      end

      last = index
      while last < @ranges.size && @ranges[last].first <= stop
        first = Math.min(first, @ranges[last].first)
        stop = Math.max(stop, @ranges[last].stop)
        last += 1
      end

      @ranges[index...last] = Range.new(first, stop)
      true
    end

    # Removes [first, stop).
    def remove(first : UInt64, stop : UInt64) : Nil
      return if first >= stop
      index = @ranges.bsearch_index { |range| range.stop > first } || return

      kept = [] of Range
      last = index
      while last < @ranges.size && @ranges[last].first < stop
        range = @ranges[last]
        kept << Range.new(range.first, first) if range.first < first
        kept << Range.new(stop, range.stop) if range.stop > stop
        last += 1
      end
      @ranges[index...last] = kept
    end

    # Removes everything below *value*.
    def remove_below(value : UInt64) : Nil
      remove(0_u64, value)
    end

    # Drops the lowest ranges until at most *count* are left.
    def keep_last(count : Int32) : Nil
      @ranges.shift(@ranges.size - count) if @ranges.size > count
    end

    def each(& : Range ->) : Nil
      @ranges.each { |range| yield range }
    end
  end
end
