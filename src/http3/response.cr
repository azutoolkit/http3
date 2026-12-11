module HTTP3
  # The response of a request received over HTTP/3: the standard library's
  # response, written to a QUIC stream.
  class Response < HTTP::Server::Response
    # Header fields of a connection, which HTTP/3 forbids (RFC 9114, 4.2).
    CONNECTION_HEADERS = {"connection", "keep-alive", "proxy-connection", "transfer-encoding", "upgrade"}

    @stream_output : Output

    # :nodoc:
    def initialize(@stream : QUIC::Stream, @head : Bool = false)
      @stream_output = uninitialized Output
      super(IO::Memory.new(0), "HTTP/1.1")
      @version = "HTTP/3.0"
      @output = @stream_output = Output.new(self, stream)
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

      fields = [{":status", status.code.to_s}]
      headers.each do |name, values|
        name = name.downcase
        next if CONNECTION_HEADERS.includes?(name)
        values.each { |value| fields << {name, value} }
      end

      @wrote_headers = true
      @stream.write(Wire.frame(Wire::HEADERS, QPACK::Encoder.encode(fields)))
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
        @stream.write(header.to_slice)
        @stream.write(slice)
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
