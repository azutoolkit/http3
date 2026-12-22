module QUIC
  # The streams of a connection with something to send, in the order they are
  # served (RFC 9218, section 10): the most urgent first. Of those as urgent, the
  # whole ones get every other turn, one stream after the other, and the rest
  # share the other turns.
  # :nodoc:
  class SendQueue
    LEVELS = 8

    @queues = Array(Deque(Stream)).new(LEVELS * 2) { Deque(Stream).new }
    @size = 0
    @whole_next = true

    getter size

    def empty? : Bool
      @size == 0
    end

    def push(stream : Stream) : Nil
      return if stream.queued?
      stream.queued = true
      queue(stream).push(stream)
      @size += 1
    end

    # Takes the stream whose turn it is.
    def shift? : Stream?
      return nil if empty?
      LEVELS.times do |urgency|
        {@whole_next, !@whole_next}.each do |whole|
          next unless stream = queue(urgency, whole).shift?
          @size -= 1
          stream.queued = false
          return stream
        end
      end
    end

    # Puts back a stream that had its turn and has more to send.
    def again(stream : Stream) : Nil
      return if stream.queued?
      stream.queued = true
      @size += 1
      @whole_next = !stream.whole?
      stream.whole? ? queue(stream).unshift(stream) : queue(stream).push(stream)
    end

    # Puts back a stream that did not get its turn.
    def back(stream : Stream) : Nil
      stream.queued = true
      @size += 1
      queue(stream).unshift(stream)
    end

    def move(stream : Stream, urgency : Int32, whole : Bool) : Nil
      queued = stream.queued?
      queue(stream).delete(stream) if queued
      stream.set_priority(urgency, whole)
      queue(stream).push(stream) if queued
    end

    private def queue(stream : Stream) : Deque(Stream)
      queue(stream.urgency, stream.whole?)
    end

    private def queue(urgency : Int32, whole : Bool) : Deque(Stream)
      @queues[urgency * 2 + (whole ? 1 : 0)]
    end
  end
end
