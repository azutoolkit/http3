module HTTP3
  # The response of a request received over HTTP/3: the standard library's
  # response, written to a QUIC stream.
  class Response < HTTP::Server::Response
    @stream_output : Output

    # :nodoc:
    def initialize(@stream : QUIC::Stream, @pace : HTTP2::Pace, @head : Bool = false)
      @stream_output = uninitialized Output
      super(IO::Memory.new(0), "HTTP/1.1")
      @version = "HTTP/3.0"
      @output = @stream_output = Output.new(self, stream)
    end

    # Sends *headers* before the response, in one with status 103 (RFC 8297):
    # `Link` fields, for what the client can load while the handler works.
    # It may be done several times, until the response begins.
    def early_hints(headers : HTTP::Headers) : Nil
      raise IO::Error.new("Headers already sent") if started? || closed?
      send(Wire.frame(Wire::HEADERS, QPACK::Encoder.encode(HTTP2::Message.response(HTTP::Status::EARLY_HINTS, headers))))
    end

    # Waits until the client was sent everything.
    # :nodoc:
    def wait : Nil
      until @stream.sent?
        wait_for_client
      end
    end

    protected def send(slice : Bytes) : Nil
      until slice.empty?
        count = @stream.write_available(slice)
        slice += count
        wait_for_client if count == 0
      end
    end

    private def wait_for_client : Nil
      @pace.moved(@stream.progress)
      @pace.wait { |left| @stream.wait_writable(left) }
    rescue ex : IO::TimeoutError
      # it may have waited for its turn
      @pace.moved(@stream.progress)
      raise ex if @pace.over?
    end

    # HTTP/3 has no connection to take over.
    def upgrade(&block : IO ->) : Nil
      # the block must stay a captured one, as in the method this overrides
      _ = block
      raise NotImplementedError.new("HTTP/3 streams can't be upgraded")
    end

    # Forgets what was set and buffered, as long as nothing was sent.
    def reset : Nil
      raise IO::Error.new("Headers already sent") if started?
      @headers.clear
      @cookies = nil
      @status = :ok
      @status_message = nil
      @output = @stream_output
      @stream_output.reset
    end

    # :nodoc:
    def started? : Bool
      @wrote_headers
    end

    # :nodoc:
    def write_headers : Nil
      send_headers
    end

    protected def send_headers : Nil
      cookies.add_response_headers(headers) if has_cookies?

      @wrote_headers = true
      send(Wire.frame(Wire::HEADERS, QPACK::Encoder.encode(HTTP2::Message.response(status, headers))))
    end

    protected def head? : Bool
      @head
    end

    # :nodoc:
    class Output < IO
      include IO::Buffered

      def initialize(@response : Response, @stream : QUIC::Stream)
        @closed = false
      end

      def closed? : Bool
        @closed
      end

      def reset : Nil
        @out_count = 0
      end

      def close : Nil
        return if closed?

        unless @response.started?
          status = @response.status
          bodiless = status.not_modified? || status.no_content? || status.informational?
          unless bodiless || @response.headers.has_key?("Content-Length")
            @response.content_length = @out_count
          end
          @out_count = 0 if @response.head?
          @response.write_headers if @out_count == 0
        end

        super
      end

      private def unbuffered_read(slice : Bytes) : NoReturn
        raise "Can't read from HTTP3::Response"
      end

      private def unbuffered_write(slice : Bytes) : Nil
        return if slice.empty?
        @response.write_headers unless @response.started?
        return if @response.head?

        header = IO::Memory.new(9)
        QUIC::VarInt.write(header, Wire::DATA)
        QUIC::VarInt.write(header, slice.size)
        @response.send(header.to_slice)
        @response.send(slice)
      rescue ex : IO::Error | QUIC::Error
        @closed = true
        raise HTTP::Server::ClientError.new("Error while writing data to the client", ex)
      end

      private def unbuffered_flush : Nil
      end

      private def unbuffered_rewind : Nil
        raise "Can't rewind HTTP3::Response"
      end

      private def unbuffered_close : Nil
        @closed = true
        @stream.close_write
      rescue IO::Error | QUIC::Error
      end
    end
  end
end
