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
      @running = 0

      # A request being served: its stream, the priority the client gave it on
      # the control stream, and whether that counts.
      private class Exchange
        getter stream : QUIC::Stream
        property update : HTTP2::Priority?
        property? ready = false

        def initialize(@stream, @update)
        end
      end

      @exchanges = {} of UInt64 => Exchange
      # Priorities of requests that have not come yet.
      @early_priorities = {} of UInt64 => HTTP2::Priority
      # Requests on streams from this ID on are refused: the client was told.
      @goaway : UInt64?
      # The stream after the last request taken.
      @next_request = 0_u64
      @max_push_id : UInt64?
      @budget : HTTP2::RateLimit

      def initialize(@quic : QUIC::Connection, @handler : HTTP::Handler | HTTP::Handler::HandlerProc, @config : Config)
        @budget = HTTP2::RateLimit.new(@config.control_burst, @config.control_rate)
      end

      def running : Int32
        @mutex.synchronize { @running }
      end

      # A request comes under way, or ends. Until then the client must stay
      # reachable.
      private def running=(change : Int32) : Nil
        @mutex.synchronize { @quic.keep_alive = (@running += change) > 0 }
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
      # waits up to *timeout* until those in flight are answered and the client
      # has the answers, and closes the connection.
      def shutdown(timeout : Time::Span) : Nil
        id = @mutex.synchronize { @goaway ||= @next_request }
        begin
          @control.try(&.write(Wire.varint_frame(Wire::GOAWAY, id)))
        rescue IO::Error | QUIC::Error
        end

        deadline = Time.instant + timeout
        while (running > 0 || !@quic.delivered?) && @quic.open? && Time.instant < deadline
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
        raise ConnectionError.new(Code::EXCESSIVE_LOAD, "too many #{what}") unless @budget.spend?
      end

      # ------------------------------------------------------- our streams

      private def open_control : Nil
        stream = @quic.open_stream(bidirectional: false)
        stream.prioritize(0, whole: true)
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
          when Wire::PRIORITY_UPDATE
            priority_update(stream, length)
          when Wire::PRIORITY_UPDATE_PUSH
            raise ConnectionError.new(Code::ID_ERROR, "PRIORITY_UPDATE for a push that was never promised")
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

      # RFC 9218, section 7.2
      private def priority_update(stream : QUIC::Stream, length : UInt64) : Nil
        spend("PRIORITY_UPDATE frames")
        raise ConnectionError.new(Code::EXCESSIVE_LOAD, "PRIORITY_UPDATE frame of #{length} bytes") if length > 4096
        payload = Bytes.new(length.to_i)
        stream.read_fully(payload)
        io = IO::Memory.new(payload)
        id = Wire.varint?(io) || raise IO::EOFError.new
        # client-initiated and bidirectional, among those it may open
        raise ConnectionError.new(Code::ID_ERROR, "PRIORITY_UPDATE for stream #{id}") if id & 0x3 != 0 || id >> 2 >= @quic.stream_limit
        priority = HTTP2::Priority.parse(String.new(payload + io.pos))

        @mutex.synchronize do
          if exchange = @exchanges[id]?
            exchange.update = priority
            prioritize(stream: exchange.stream, priority: priority) if exchange.ready?
          elsif id >= @next_request
            @early_priorities[id] = priority
          end
        end
      rescue IO::EOFError
        raise ConnectionError.new(Code::FRAME_ERROR, "truncated PRIORITY_UPDATE frame")
      end

      private def prioritize(stream : QUIC::Stream, priority : HTTP2::Priority) : Nil
        stream.prioritize(priority.urgency, priority.whole?)
      end

      # A proxy may carry several clients on one connection: none may have its
      # responses sent before the others' (RFC 9218, section 13.1).
      FORWARDED = {"Via", "Forwarded", "X-Forwarded-For"}

      private def take_priority(stream : QUIC::Stream, headers : HTTP::Headers) : Nil
        return if FORWARDED.any? { |name| headers.has_key?(name) }
        @mutex.synchronize do
          exchange = @exchanges[stream.id]? || return
          exchange.ready = true
          # what comes on the control stream is newer than the request
          prioritize(stream, exchange.update || HTTP2::Priority.parse(headers["Priority"]?))
        end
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
      def skip_frame(stream : IO, type : UInt64, length : UInt64, deadline : Time::Instant? = nil) : Nil
        if Wire::HTTP2_ONLY.includes?(type) || type.in?(Wire::SETTINGS, Wire::GOAWAY, Wire::MAX_PUSH_ID, Wire::CANCEL_PUSH, Wire::PUSH_PROMISE, Wire::PRIORITY_UPDATE, Wire::PRIORITY_UPDATE_PUSH)
          raise ConnectionError.new(Code::FRAME_UNEXPECTED, "frame type #{type}")
        end
        spend("unknown frames")

        buffer = uninitialized UInt8[4096]
        while length > 0
          limit_wait(stream, deadline)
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
            @exchanges[stream.id] = Exchange.new(stream, @early_priorities.delete(stream.id))
            false
          end
        end
        return reject(stream, Code::REQUEST_REJECTED) if refused

        request = read_request(stream)
        take_priority(stream, request.headers)

        # handlers of requests the client cancelled still run: they count, or
        # cancelling would buy unlimited concurrency
        if running >= @config.quic.max_streams_bidi
          spend("requests beyond the limit")
          return reject(stream, Code::REQUEST_REJECTED)
        end
        self.running = 1
        begin
          handle(stream, request)
        ensure
          self.running = -1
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
      ensure
        @mutex.synchronize { @exchanges.delete(stream.id) }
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
            skip_frame(stream, type, length, deadline)
          end
        end
        stream.read_timeout = nil

        build(stream, Session.well_formed { HTTP2::Message.request(fields) })
      end

      private def limit_wait(stream : IO, deadline : Time::Instant?) : Nil
        stream.read_timeout = remaining(deadline) if deadline && stream.is_a?(QUIC::Stream)
      end

      private def remaining(deadline : Time::Instant) : Time::Span
        span = deadline - Time.instant
        raise IO::TimeoutError.new("header section timed out") unless span > Time::Span.zero
        span
      end

      # Reads and decodes a field section of *length* bytes.
      def read_fields(stream : IO, length : UInt64, deadline : Time::Instant? = nil) : Array({String, String})
        # what encodes the fields is no smaller than what they count for
        # less 32 bytes each, so a larger block cannot hold an acceptable section
        if length > @config.max_field_section_size
          raise StreamError.new(Code::EXCESSIVE_LOAD, "field section of #{length} bytes")
        end

        block = Bytes.new(length.to_i)
        offset = 0
        while offset < block.size
          limit_wait(stream, deadline)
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

      # The rules of a well-formed message are those of HTTP/2 (RFC 9114,
      # section 4.1.2).
      def self.well_formed(&)
        yield
      rescue ex : HTTP2::Message::Malformed
        raise StreamError.new(Code::MESSAGE_ERROR, ex.message)
      end

      private def build(stream : QUIC::Stream, head : HTTP2::Message::Request) : HTTP::Request
        length = head.content_length
        if stream.read_finished?
          raise StreamError.new(Code::MESSAGE_ERROR, "content-length without a body") if length && length > 0
        else
          body = Body.new(self, stream, length, pace(@config.read_timeout))
        end

        request = HTTP::Request.new(head.method, head.resource, head.headers, body)
        request.http3!
        request
      rescue ArgumentError
        # a method or path the standard library refuses
        raise StreamError.new(Code::MESSAGE_ERROR, "invalid request")
      end

      private def pace(patience : Time::Span) : HTTP2::Pace
        HTTP2::Pace.new(patience, @config.min_transfer_rate)
      end

      private def handle(stream : QUIC::Stream, request : HTTP::Request) : Nil
        response = Response.new(stream, pace(@config.write_timeout), head: request.method == "HEAD")
        context = HTTP::Server::Context.new(request, response)
        address(context)

        begin
          @handler.call(context)
        rescue ex : HTTP::Server::ClientError
          Log.debug(exception: ex) { "Request ended early" }
          stream.reset(Code::REQUEST_CANCELLED.value)
        rescue ex
          # a client that goes away is not a fault of the handler
          if stream.abandoned?
            stream.reset(Code::REQUEST_CANCELLED.value)
            return
          end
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
        response.wait
      rescue ex : IO::TimeoutError
        Log.debug { "HTTP/3 response not taken: #{ex.message}" }
        stream.reset(Code::REQUEST_CANCELLED.value)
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
