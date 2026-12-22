module HTTP3
  # The body of a request: the DATA frames of its stream. The trailer
  # section, when there is one, is checked and dropped.
  # :nodoc:
  class Body < IO
    # Whether the client's side of the stream was read to its end.
    getter? complete = false

    @remaining = 0_u64
    @received = 0_u64
    @trailers = false

    # What the client sends, read at its pace.
    private class Input < IO
      def initialize(@stream : QUIC::Stream, @pace : HTTP2::Pace)
      end

      def read(slice : Bytes) : Int32
        return 0 if slice.empty?
        loop do
          if count = @stream.read_available(slice)
            return count
          end
          @pace.wait { |left| @stream.wait_readable(left) }
        end
      end

      def write(slice : Bytes) : NoReturn
        raise IO::Error.new("can't write to a request body")
      end
    end

    @input : Input

    def initialize(@session : Server::Session, @stream : QUIC::Stream, @content_length : UInt64?, @pace : HTTP2::Pace)
      @input = Input.new(@stream, @pace)
    end

    def read(slice : Bytes) : Int32
      return 0 if slice.empty? || @complete

      while @remaining == 0
        return 0 unless next_frame
      end

      count = @input.read(slice[0, Math.min(slice.size.to_u64, @remaining)])
      raise ConnectionError.new(Code::FRAME_ERROR, "stream ended inside a DATA frame") if count == 0
      @remaining -= count
      @pace.moved(count)
      count
    rescue ex : ConnectionError
      @session.fail(ex.code, ex.message)
      raise IO::Error.new(ex.message)
    rescue ex : StreamError
      @session.reject(@stream, ex.code)
      raise IO::Error.new(ex.message)
    rescue IO::EOFError
      @session.fail(Code::FRAME_ERROR, "truncated frame")
      raise IO::Error.new("truncated frame")
    rescue ex : QUIC::StreamError
      @session.reject(@stream, Code::REQUEST_CANCELLED)
      raise IO::Error.new("the client cancelled the request")
    end

    def write(slice : Bytes) : NoReturn
      raise IO::Error.new("can't write to a request body")
    end

    # Reads the header of the next frame. False at the end of the stream.
    private def next_frame : Bool
      type = Wire.varint?(@input)
      unless type
        @complete = true
        if (expected = @content_length) && expected != @received
          raise StreamError.new(Code::MESSAGE_ERROR, "content-length differs from the body received")
        end
        return false
      end
      length = Wire.varint(@input)

      case type
      when Wire::DATA
        raise ConnectionError.new(Code::FRAME_UNEXPECTED, "DATA after the trailer section") if @trailers
        @received += length
        if (expected = @content_length) && @received > expected
          raise StreamError.new(Code::MESSAGE_ERROR, "body larger than content-length")
        end
        @session.spend("empty DATA frames") if length == 0
        @remaining = length
      when Wire::HEADERS
        raise ConnectionError.new(Code::FRAME_UNEXPECTED, "second trailer section") if @trailers
        @trailers = true
        fields = @session.read_fields(@input, length)
        Server::Session.well_formed { HTTP2::Message.trailers(fields) }
      else
        @session.skip_frame(@input, type, length)
      end
      true
    end
  end
end
