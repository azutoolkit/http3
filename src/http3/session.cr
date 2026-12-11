class HTTP::Request
  # :nodoc:
  #
  # `version=` only takes the HTTP/1 versions.
  def http3! : Nil
    @version = "HTTP/3.0"
  end
end

module HTTP3
  class Server
    # One client's connection: its control and QPACK streams, and its
    # requests.
    # :nodoc:
    class Session
      getter quic : QUIC::Connection

      @control : QUIC::Stream?
      @peer_streams = Set(UInt64).new
      @mutex = Mutex.new
      @running = Atomic(Int32).new(0)
      # Requests on streams from this ID on are refused: the client was told.
      @goaway : UInt64?
      # The stream after the last request taken.
      @next_request = 0_u64
      @max_push_id : UInt64?
      @budget : HTTP2::Budget

      def initialize(@quic : QUIC::Connection, @handler : HTTP::Handler | HTTP::Handler::HandlerProc, @config : Config)
        @budget = HTTP2::Budget.new(@config.control_burst, @config.control_rate)
      end

      def running : Int32
        @running.get
      end

      # Serves the connection until it is over.
      def run : Nil
        open_control
        while stream = @quic.accept
          if stream.bidirectional?
            spawn request(stream)
          else
            spawn unidirectional(stream)
          end
        end
      end

      # Tells the client to send no more requests (RFC 9114, section 5.2),
      # waits up to *timeout* for those in flight, and closes the connection.
      def shutdown(timeout : Time::Span) : Nil
        id = @mutex.synchronize { @goaway ||= @next_request }
        begin
          @control.try(&.write(Wire.varint_frame(Wire::GOAWAY, id)))
        rescue IO::Error | QUIC::Error
        end

        deadline = Time.instant + timeout
        while running > 0 && @quic.open? && Time.instant < deadline
          sleep 5.milliseconds
        end
        @quic.close(Code::NO_ERROR.value)
      end

      # Ends the connection with an error.
      def fail(code : Code, reason : String? = nil) : Nil
        Log.debug { "HTTP/3 connection error #{code}: #{reason}" }
        @quic.close(code.value, reason || "")
      end

      # Ends one request with an error.
      def reject(stream : QUIC::Stream, code : Code) : Nil
        stream.stop_reading(code.value)
        stream.reset(code.value)
      rescue IO::Error | QUIC::Error
      end

      # Counts something a client can repeat at no cost to itself.
      def spend(what : String) : Nil
        raise ConnectionError.new(Code::EXCESSIVE_LOAD, "too many #{what}") unless @budget.take?
      end

      # ------------------------------------------------------- our streams

      private def open_control : Nil
        stream = @quic.open_stream(bidirectional: false)
        stream.write_timeout = @config.write_timeout
        settings = IO::Memory.new(16)
        QUIC::VarInt.write(settings, Wire::SETTINGS_MAX_FIELD_SECTION_SIZE)
        QUIC::VarInt.write(settings, @config.max_field_section_size)

        io = IO::Memory.new(32)
        QUIC::VarInt.write(io, Wire::STREAM_CONTROL)
        Wire.frame(io, Wire::SETTINGS, settings.to_slice)
        stream.write(io.to_slice)
        @control = stream
      rescue QUIC::StreamLimitError
        fail(Code::STREAM_CREATION_ERROR, "the client allows no control stream")
      rescue IO::Error | QUIC::Error
      end

      # ------------------------------------------------ the client's streams

      private def unidirectional(stream : QUIC::Stream) : Nil
        critical = false
        stream.read_timeout = @config.header_timeout
        type = Wire.varint?(stream) || return
        stream.read_timeout = nil

        case type
        when Wire::STREAM_CONTROL, Wire::STREAM_QPACK_ENCODER, Wire::STREAM_QPACK_DECODER
          unless @mutex.synchronize { @peer_streams.add?(type) }
            raise ConnectionError.new(Code::STREAM_CREATION_ERROR, "second stream of type #{type}")
          end
          critical = true
          case type
          when Wire::STREAM_CONTROL       then control(stream)
          when Wire::STREAM_QPACK_ENCODER then qpack_encoder(stream)
          else                                 qpack_decoder(stream)
          end
          # none of them may end (RFC 9114, section 6.2.1)
          raise ConnectionError.new(Code::CLOSED_CRITICAL_STREAM, "the client closed a critical stream")
        when Wire::STREAM_PUSH
          raise ConnectionError.new(Code::STREAM_CREATION_ERROR, "push stream from a client")
        else
          spend("streams of unknown types")
          stream.stop_reading(Code::STREAM_CREATION_ERROR.value)
        end
      rescue ex : ConnectionError
        fail(ex.code, ex.message)
      rescue IO::EOFError
        fail(critical ? Code::CLOSED_CRITICAL_STREAM : Code::FRAME_ERROR, "truncated frame")
      rescue QUIC::StreamError
        fail(Code::CLOSED_CRITICAL_STREAM, "the client reset a critical stream") if critical
      rescue IO::TimeoutError
        stream.stop_reading(Code::STREAM_CREATION_ERROR.value)
      rescue IO::Error | QUIC::Error
        # the connection is over
      end

      private def control(stream : QUIC::Stream) : Nil
        first = true
        goaway = nil
        while type = Wire.varint?(stream)
          length = Wire.varint(stream)
          raise ConnectionError.new(Code::MISSING_SETTINGS, "the control stream does not start with SETTINGS") if first && type != Wire::SETTINGS

          case type
          when Wire::SETTINGS
            raise ConnectionError.new(Code::FRAME_UNEXPECTED, "second SETTINGS frame") unless first
            settings(stream, length)
          when Wire::GOAWAY
            id = single_varint(stream, length)
            raise ConnectionError.new(Code::ID_ERROR, "GOAWAY with a larger ID than the one before") if goaway && id > goaway
            goaway = id
          when Wire::MAX_PUSH_ID
            id = single_varint(stream, length)
            raise ConnectionError.new(Code::ID_ERROR, "MAX_PUSH_ID smaller than the one before") if (max = @max_push_id) && id < max
            @max_push_id = id
          when Wire::CANCEL_PUSH
            single_varint(stream, length)
            # this server pushes nothing
            raise ConnectionError.new(Code::ID_ERROR, "CANCEL_PUSH for a push that was never promised")
          when Wire::DATA, Wire::HEADERS, Wire::PUSH_PROMISE
            raise ConnectionError.new(Code::FRAME_UNEXPECTED, "frame type #{type} on the control stream")
          else
            skip_frame(stream, type, length)
          end
          first = false
        end
      end

      private def settings(stream : QUIC::Stream, length : UInt64) : Nil
        raise ConnectionError.new(Code::EXCESSIVE_LOAD, "SETTINGS frame of #{length} bytes") if length > 4096
        payload = Bytes.new(length.to_i)
        stream.read_fully(payload)
        io = IO::Memory.new(payload)
        seen = Set(UInt64).new

        while id = Wire.varint?(io)
          Wire.varint(io)
          raise ConnectionError.new(Code::SETTINGS_ERROR, "setting #{id} given twice") unless seen.add?(id)
          raise ConnectionError.new(Code::SETTINGS_ERROR, "setting #{id} belongs to HTTP/2") if Wire::SETTINGS_HTTP2_ONLY.includes?(id)
        end
      rescue IO::EOFError
        raise ConnectionError.new(Code::FRAME_ERROR, "truncated SETTINGS frame")
      end

      private def single_varint(stream : QUIC::Stream, length : UInt64) : UInt64
        # a length nobody would send by mistake is refused as a load, before
        # any of it arrives
        raise ConnectionError.new(Code::EXCESSIVE_LOAD, "frame of #{length} bytes for one integer") if length > 4096
        raise ConnectionError.new(Code::FRAME_ERROR, "frame of #{length} bytes for one integer") if length == 0 || length > 8
        payload = Bytes.new(length.to_i)
        stream.read_fully(payload)
        io = IO::Memory.new(payload)
        value = Wire.varint(io)
        raise ConnectionError.new(Code::FRAME_ERROR, "frame larger than its integer") unless io.pos == length
        value
      rescue IO::EOFError
        raise ConnectionError.new(Code::FRAME_ERROR, "truncated frame")
      end

      # Drops a frame this server has no use for.
      def skip_frame(stream : QUIC::Stream, type : UInt64, length : UInt64) : Nil
        if Wire::HTTP2_ONLY.includes?(type) || type.in?(Wire::SETTINGS, Wire::GOAWAY, Wire::MAX_PUSH_ID, Wire::CANCEL_PUSH, Wire::PUSH_PROMISE)
          raise ConnectionError.new(Code::FRAME_UNEXPECTED, "frame type #{type}")
        end
        spend("unknown frames")

        buffer = uninitialized UInt8[4096]
        while length > 0
          count = stream.read(buffer.to_slice[0, Math.min(length, 4096_u64)])
          raise IO::EOFError.new if count == 0
          length -= count
        end
      end

      # The client's QPACK encoder speaks to a decoder without a table: it
      # may only say that the table's capacity is zero (RFC 9204, section 4.3).
      private def qpack_encoder(stream : QUIC::Stream) : Nil
        while byte = stream.read_byte
          if byte & 0xe0 == 0x20 && Wire.prefixed(stream, byte, 5) == 0
            spend("QPACK instructions")
            next
          end
          raise ConnectionError.new(Code::QPACK_ENCODER_STREAM_ERROR, "instruction for a dynamic table of capacity zero")
        end
      rescue ArgumentError
        raise ConnectionError.new(Code::QPACK_ENCODER_STREAM_ERROR, "integer too large")
      end

      # The client's QPACK decoder has nothing to acknowledge: this server's
      # field sections use no dynamic table (RFC 9204, section 4.4).
      private def qpack_decoder(stream : QUIC::Stream) : Nil
        while byte = stream.read_byte
          if byte & 0xc0 == 0x40
            # a stream was cancelled
            Wire.prefixed(stream, byte, 6)
            spend("QPACK instructions")
            next
          end
          raise ConnectionError.new(Code::QPACK_DECODER_STREAM_ERROR, "acknowledgement of what was never sent")
        end
      rescue ArgumentError
        raise ConnectionError.new(Code::QPACK_DECODER_STREAM_ERROR, "integer too large")
      end

      # ----------------------------------------------------------- requests

      private def request(stream : QUIC::Stream) : Nil
        refused = @mutex.synchronize do
          if (goaway = @goaway) && stream.id >= goaway
            true
          else
            @next_request = Math.max(@next_request, stream.id + 4)
            false
          end
        end
        return reject(stream, Code::REQUEST_REJECTED) if refused

        stream.write_timeout = @config.write_timeout
        request = read_request(stream)

        # handlers of requests the client cancelled still run: they count, or
        # cancelling would buy unlimited concurrency
        if @running.get >= @config.quic.max_streams_bidi
          spend("requests beyond the limit")
          return reject(stream, Code::REQUEST_REJECTED)
        end
        @running.add(1)
        begin
          handle(stream, request)
        ensure
          @running.sub(1)
        end
      rescue ex : ConnectionError
        fail(ex.code, ex.message)
      rescue ex : StreamError
        Log.debug { "HTTP/3 request refused: #{ex.message}" }
        begin
          spend("malformed requests")
          reject(stream, ex.code)
        rescue excess : ConnectionError
          fail(excess.code, excess.message)
        end
      rescue IO::EOFError
        fail(Code::FRAME_ERROR, "truncated frame")
      rescue IO::TimeoutError
        reject(stream, Code::REQUEST_REJECTED)
      rescue QUIC::StreamError
        reject(stream, Code::REQUEST_CANCELLED)
      rescue IO::Error | QUIC::Error
        # the connection is over
      end

      # Reads the header section of a request, within the time a client has
      # for it, and makes the standard library's request of it.
      private def read_request(stream : QUIC::Stream) : HTTP::Request
        deadline = Time.instant + @config.header_timeout
        fields = nil
        until fields
          stream.read_timeout = remaining(deadline)
          type = Wire.varint?(stream) || raise StreamError.new(Code::REQUEST_INCOMPLETE, "stream ended before the header section")
          length = Wire.varint(stream)
          case type
          when Wire::HEADERS
            fields = read_fields(stream, length, deadline)
          when Wire::DATA
            raise ConnectionError.new(Code::FRAME_UNEXPECTED, "DATA before the header section")
          else
            skip_frame(stream, type, length)
          end
        end
        stream.read_timeout = @config.read_timeout

        received = Session.headers(fields)
        if error = HTTP2::Fields.request_error(received) || authority_error(received)
          raise StreamError.new(Code::MESSAGE_ERROR, error)
        end
        build(stream, received)
      end

      private def remaining(deadline : Time::Instant) : Time::Span
        span = deadline - Time.instant
        raise IO::TimeoutError.new("header section timed out") unless span > Time::Span.zero
        span
      end

      # Reads and decodes a field section of *length* bytes.
      def read_fields(stream : QUIC::Stream, length : UInt64, deadline : Time::Instant? = nil) : Array({String, String})
        # what encodes the fields is no smaller than what they count for
        # less 32 bytes each, so a larger block cannot hold an acceptable section
        if length > @config.max_field_section_size
          raise StreamError.new(Code::EXCESSIVE_LOAD, "field section of #{length} bytes")
        end

        block = Bytes.new(length.to_i)
        offset = 0
        while offset < block.size
          stream.read_timeout = remaining(deadline) if deadline
          count = stream.read(block + offset)
          raise IO::EOFError.new if count == 0
          offset += count
        end
        QPACK::Decoder.decode(block, @config.max_field_section_size)
      rescue ex : QPACK::TooLarge
        raise StreamError.new(Code::EXCESSIVE_LOAD, ex.message)
      rescue ex : QPACK::Error
        raise ConnectionError.new(Code::QPACK_DECOMPRESSION_FAILED, ex.message)
      end

      # The fields as a header set. Raises `StreamError` for a name the
      # rules of HTTP/3 refuse before anything else looks at it: uppercase
      # letters are lost once the names are compared without case.
      def self.headers(fields : Array({String, String})) : HTTP::Headers
        headers = HTTP::Headers.new
        fields.each do |name, value|
          if name.empty? || name.each_byte.any? { |byte| 0x41 <= byte <= 0x5a }
            raise StreamError.new(Code::MESSAGE_ERROR, "invalid field name")
          end
          headers.add(name, value)
        end
        headers
      rescue ArgumentError
        raise StreamError.new(Code::MESSAGE_ERROR, "invalid field")
      end

      # RFC 9114, section 4.3.1: a request for a scheme with an authority
      # names it, in :authority or in Host, and never with an empty value.
      private def authority_error(headers : HTTP::Headers) : String?
        return nil if headers[":method"] == "CONNECT"
        authority = headers[":authority"]?
        host = headers["host"]?
        return "empty :authority" if authority && authority.empty?
        return "empty host" if host && host.empty?
        return "request without :authority or host" if !authority && !host && headers[":scheme"].in?("http", "https")
        nil
      end

      private def build(stream : QUIC::Stream, received : HTTP::Headers) : HTTP::Request
        method = received[":method"]
        authority = received[":authority"]?
        resource = method == "CONNECT" ? authority.to_s : received[":path"]

        headers = HTTP::Headers.new
        cookies = nil
        received.each do |name, values|
          next if name.starts_with?(':')
          if name == "cookie"
            # split by clients for compression (RFC 9114, section 4.2.1)
            (cookies ||= [] of String).concat(values)
          else
            values.each { |value| headers.add(name, value) }
          end
        end
        headers["Cookie"] = cookies.join("; ") if cookies
        headers["Host"] = authority if authority && !headers.has_key?("Host")

        length = begin
          HTTP2::Fields.content_length(received)
        rescue ArgumentError
          raise StreamError.new(Code::MESSAGE_ERROR, "invalid content-length")
        end
        if stream.read_finished?
          raise StreamError.new(Code::MESSAGE_ERROR, "content-length without a body") if length && length > 0
          body = nil
        else
          body = Body.new(self, stream, length)
        end

        request = HTTP::Request.new(method, resource, headers, body)
        request.http3!
        request
      rescue ArgumentError
        # a method or path the standard library refuses
        raise StreamError.new(Code::MESSAGE_ERROR, "invalid request")
      end

      private def handle(stream : QUIC::Stream, request : HTTP::Request) : Nil
        response = Response.new(stream, head: request.method == "HEAD")
        context = HTTP::Server::Context.new(request, response)
        address(context)

        begin
          @handler.call(context)
        rescue ex : IO::Error | QUIC::Error | HTTP::Server::ClientError
          Log.debug(exception: ex) { "Request ended early" }
        rescue ex
          Log.error(exception: ex) { "Unhandled exception on HTTP::Handler" }
          crash(stream, response)
        ensure
          begin
            response.close
          rescue IO::Error | QUIC::Error | HTTP::Server::ClientError
            # the client went away
          end
          # the answer is complete: a client still sending its request must
          # stop (RFC 9114, section 4.1.2)
          body = request.body
          stream.stop_reading(Code::NO_ERROR.value) if body.is_a?(Body) && !body.complete?
        end
      end

      private def address(context : HTTP::Server::Context) : Nil
        request = context.request
        request.remote_address = @quic.remote_address
        request.local_address = @quic.local_address
        {% if HTTP::Server::Context.has_method?(:remote_address=) %}
          context.remote_address = @quic.remote_address
          context.local_address = @quic.local_address
        {% end %}
      end

      private def crash(stream : QUIC::Stream, response : Response) : Nil
        if response.started?
          stream.reset(Code::INTERNAL_ERROR.value)
        else
          response.respond_with_status(:internal_server_error)
        end
      rescue IO::Error | QUIC::Error | HTTP::Server::ClientError
      end
    end
  end
end
