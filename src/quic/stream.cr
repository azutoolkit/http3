module QUIC
  # The peer reset the stream, or asked this endpoint to stop sending on it.
  class StreamError < Error
    getter code : UInt64

    def initialize(@code : UInt64, message : String)
      super(message)
    end
  end

  # The connection ended, with the error that ended it.
  class ConnectionClosed < Error
    getter code : UInt64
    # Whether the code is the application's (HTTP/3's) or the transport's.
    getter? application : Bool
    # Whether the peer closed the connection.
    getter? remote : Bool

    def initialize(@code : UInt64, @application : Bool, @remote : Bool, message : String = "")
      super(message.empty? ? "connection closed" : message)
    end
  end

  # A stream of a connection (RFC 9000, sections 2 and 3). An `IO`: reads and
  # writes wait, for data, for the peer's flow control window, or for room in
  # the send buffer, up to `read_timeout` and `write_timeout`.
  class Stream < IO
    getter id : UInt64
    property read_timeout : Time::Span?
    property write_timeout : Time::Span?

    # :nodoc:
    getter send : SendBuffer?
    # :nodoc:
    getter recv : RecvBuffer?
    # The highest offset the peer lets this endpoint send.
    # :nodoc:
    property send_limit : UInt64
    # The highest offset this endpoint lets the peer send.
    # :nodoc:
    property recv_limit : UInt64
    # The size of the receive window, and whether a reader found nothing since
    # it last moved: then the window may be what slows the peer down.
    # :nodoc:
    property recv_window : UInt64
    # :nodoc:
    property? waited : Bool = false
    # What `Connection#stream_progress` saw last of what was sent on the stream
    # and on the connection.
    # :nodoc:
    property sent_seen = 0_u64
    # :nodoc:
    property data_sent_seen = 0_u64
    # Streams with a lower urgency are sent first (0 to 7). Of those as urgent,
    # one that is `whole` is sent to its end before the next.
    # :nodoc:
    getter urgency : Int32 = 3
    # :nodoc:
    getter? whole : Bool = false
    # :nodoc:
    property? queued : Bool = false
    # :nodoc:
    property? limit_dirty : Bool = false
    # The code of the RESET_STREAM frame sent, and whether it was acknowledged.
    # :nodoc:
    property reset_sent : UInt64?
    # :nodoc:
    property? reset_acked : Bool = false
    # The code the peer reset the stream with.
    # :nodoc:
    property reset_received : UInt64?
    # The code the peer asked to stop sending with.
    # :nodoc:
    property stop_received : UInt64?
    # :nodoc:
    property stop_sent : UInt64?
    # :nodoc:
    property? removed : Bool = false
    # Whether the application took the stream from `Connection#accept`.
    # :nodoc:
    property? accepted : Bool = false

    @readable = Channel(Nil).new(1)
    @writable = Channel(Nil).new(1)

    # :nodoc:
    def initialize(@connection : Connection, @id : UInt64, sending : Bool, receiving : Bool, @send_limit : UInt64, @recv_limit : UInt64)
      @recv_window = @recv_limit
      @send = SendBuffer.new if sending
      @recv = RecvBuffer.new if receiving
    end

    # Whether both ends can send (stream IDs with bit 1 clear).
    def bidirectional? : Bool
      id & 0x2 == 0
    end

    def client_initiated? : Bool
      id & 0x1 == 0
    end

    def read(slice : Bytes) : Int32
      return 0 if slice.empty?
      loop do
        if count = @connection.stream_read(self, slice)
          return count
        end
        wait_readable(read_timeout)
      end
    end

    # Reads what is there, without waiting: nil when nothing is, 0 at the end.
    def read_available(slice : Bytes) : Int32?
      @connection.stream_read(self, slice)
    end

    def write(slice : Bytes) : Nil
      until slice.empty?
        count = @connection.stream_write(self, slice)
        slice += count
        wait_writable(write_timeout) if count == 0
      end
    end

    # Waits until there may be something to read.
    def wait_readable(timeout : Time::Span?) : Nil
      wait(@readable, timeout, "read")
    end

    # Waits until there may be room to write.
    def wait_writable(timeout : Time::Span?) : Nil
      wait(@writable, timeout, "write")
    end

    # Sets when the stream is sent, among the others of its connection.
    def prioritize(urgency : Int32, whole : Bool) : Nil
      @connection.stream_prioritize(self, urgency.clamp(0, 7), whole)
    end

    # :nodoc:
    def set_priority(@urgency : Int32, @whole : Bool) : Nil
    end

    # Writes what fits the send buffer, without waiting. Returns the count.
    def write_available(slice : Bytes) : Int32
      @connection.stream_write(self, slice)
    end

    # Whether the end was written, and all of it sent at least once.
    def sent? : Bool
      @connection.stream_sent?(self)
    end

    # Whether the peer gave the stream up, or this endpoint did.
    def abandoned? : Bool
      !@connection.open? || !(reset_sent || reset_received || stop_received).nil?
    end

    # Bytes the peer took since the last call, on the stream or, while that
    # waits for its turn, on the connection.
    # :nodoc:
    def progress : UInt64
      @connection.stream_progress(self)
    end

    # Ends the stream after what was written. The peer can still send.
    def close_write : Nil
      @connection.stream_finish(self)
    end

    # Ends the sending side; see `stop_reading` and `reset`.
    def close : Nil
      close_write
    end

    def closed? : Bool
      send.try(&.finished?) || false
    end

    # Whether the peer ended the stream and everything it sent was read.
    def read_finished? : Bool
      @connection.stream_read_finished?(self)
    end

    # Abandons sending: the peer is told with RESET_STREAM and *code*.
    def reset(code : UInt64) : Nil
      @connection.stream_reset(self, code)
    end

    # Asks the peer to stop sending, with STOP_SENDING and *code*. What it
    # sent is dropped.
    def stop_reading(code : UInt64) : Nil
      @connection.stream_stop(self, code)
    end

    # Waits until everything written was acknowledged, the stream was reset
    # or the connection closed.
    def flush_acknowledged(timeout : Time::Span? = write_timeout) : Nil
      until @connection.stream_flushed?(self)
        wait(@writable, timeout, "write")
      end
    end

    # :nodoc:
    def notify_readable : Nil
      select
      when @readable.send(nil)
      else
      end
    end

    # :nodoc:
    def notify_writable : Nil
      select
      when @writable.send(nil)
      else
      end
    end

    private def wait(channel : Channel(Nil), timeout : Time::Span?, operation : String) : Nil
      if timeout
        select
        when channel.receive
        when timeout(timeout)
          raise IO::TimeoutError.new("#{operation} timed out")
        end
      else
        channel.receive
      end
    end

    # Whether nothing more will be sent or resent on the stream.
    # :nodoc:
    def send_done? : Bool
      send = @send || return true
      send.complete? || (!reset_sent.nil? && reset_acked?)
    end

    # Whether the peer has all that was written so far, the end included when
    # it was written too.
    # :nodoc:
    def delivered? : Bool
      send = @send || return true
      return true if send_done?
      !send.finished? && reset_sent.nil? && send.flushed?
    end

    # Whether everything the peer will ever send on the stream arrived.
    # :nodoc:
    def recv_done? : Bool
      recv = @recv || return true
      final = recv.final_size || return false
      !reset_received.nil? || recv.read_offset + recv.available == final
    end
  end
end
