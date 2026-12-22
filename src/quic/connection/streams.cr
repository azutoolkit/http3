module QUIC
  # Opening a stream the peer's limit does not allow yet.
  class StreamLimitError < Error
  end

  class Connection
    @streams = Hash(UInt64, Stream).new
    @accept_queue = Deque(Stream).new
    @accept_signal = Channel(Nil).new(1)
    @handshake_signal = Channel(Nil).new

    # Frames to send that are not derived from state: resets, connection IDs.
    @control = Deque(Frame).new
    # Streams with data to send, served in turn.
    @sendable = SendQueue.new
    # Streams that wait for the peer's flow control window.
    @blocked = Set(Stream).new
    # Streams whose receive window grew: MAX_STREAM_DATA is due.
    @dirty = Deque(Stream).new

    # streams opened, by whom and of which kind
    @local_bidi = 0_u64
    @local_uni = 0_u64
    @peer_bidi = 0_u64
    @peer_uni = 0_u64
    # how many the peer lets this endpoint open, and the other way around
    @max_local_bidi = 0_u64
    @max_local_uni = 0_u64
    @max_peer_bidi = 0_u64
    @max_peer_uni = 0_u64
    @max_streams_bidi_dirty = false
    @max_streams_uni_dirty = false

    # connection flow control
    @send_max_data = 0_u64
    @sent_data = 0_u64
    @recv_max_data = 0_u64
    @recv_data = 0_u64
    @recv_consumed = 0_u64
    @max_data_dirty = false

    # the peer's limits on what this endpoint sends on a new stream
    @send_limit_local_bidi = 0_u64
    @send_limit_peer_bidi = 0_u64
    @send_limit_uni = 0_u64

    private def setup_streams : Nil
      @recv_max_data = @config.max_data
      @max_peer_bidi = @config.max_streams_bidi
      @max_peer_uni = @config.max_streams_uni
    end

    private def apply_peer_stream_limits(params : TransportParameters) : Nil
      @send_max_data = params.initial_max_data
      @max_local_bidi = params.initial_max_streams_bidi
      @max_local_uni = params.initial_max_streams_uni
      # "local" and "remote" are the peer's point of view
      @send_limit_local_bidi = params.initial_max_stream_data_bidi_remote
      @send_limit_peer_bidi = params.initial_max_stream_data_bidi_local
      @send_limit_uni = params.initial_max_stream_data_uni
    end

    # ------------------------------------------------------- the application

    # Waits for the handshake to complete. Returns whether it did.
    def wait_handshake(timeout : Time::Span = @config.handshake_timeout) : Bool
      select
      when @handshake_signal.receive?
      when timeout(timeout)
      end
      synchronize { handshake_complete? && open? }
    end

    # Opens a stream. Raises `StreamLimitError` when the peer allows no more
    # for now, `ConnectionClosed` when the connection is over.
    def open_stream(bidirectional : Bool = true) : Stream
      synchronize do
        raise closed_error unless open?
        raise StreamLimitError.new("the handshake is not complete") unless handshake_complete?

        opened = bidirectional ? @local_bidi : @local_uni
        limit = bidirectional ? @max_local_bidi : @max_local_uni
        raise StreamLimitError.new("the peer allows #{limit} streams") if opened >= limit

        id = (opened << 2) | (bidirectional ? 0_u64 : 2_u64) | (server? ? 1_u64 : 0_u64)
        if bidirectional
          @local_bidi += 1
          stream = Stream.new(self, id, true, true, @send_limit_local_bidi, @config.max_stream_data)
        else
          @local_uni += 1
          stream = Stream.new(self, id, true, false, @send_limit_uni, 0_u64)
        end
        stream.accepted = true
        @streams[id] = stream
      end
    end

    # The next stream the peer opened, without waiting.
    def accept? : Stream?
      synchronize do
        stream = @accept_queue.shift? || return nil
        stream.accepted = true
        credit(stream) if stream.removed?
        stream
      end
    end

    # Waits for the peer to open a stream. Nil when the connection is over.
    def accept : Stream?
      loop do
        if stream = accept?
          return stream
        end
        return nil unless synchronize { open? }
        @accept_signal.receive?
      end
    end

    private def closed_error : ConnectionClosed
      @close_error || ConnectionClosed.new(0_u64, false, false)
    end

    private def wake : Nil
      @on_wake.try(&.call)
    end

    # :nodoc:
    def stream_read(stream : Stream, slice : Bytes) : Int32?
      synchronize do
        recv = stream.recv || raise IO::Error.new("stream #{stream.id} is send-only")
        if code = stream.reset_received
          raise StreamError.new(code, "stream reset by the peer")
        end

        count = recv.read(slice)
        if count > 0
          consumed(stream, count.to_u64)
          return count
        end
        stream.waited = true
        return 0 if recv.finished?
        raise closed_error unless open?
        nil
      end
    end

    # :nodoc:
    def stream_write(stream : Stream, slice : Bytes) : Int32
      synchronize do
        send = stream.send || raise IO::Error.new("stream #{stream.id} is receive-only")
        raise closed_error unless open?
        if code = stream.stop_received
          raise StreamError.new(code, "the peer stopped reading the stream")
        end
        raise IO::Error.new("stream #{stream.id} is closed") if send.finished? || stream.reset_sent

        room = room(send)
        return 0 if room <= 0
        count = Math.min(room, slice.size)
        send.write(slice[0, count])
        enqueue(stream)
        wake
        count
      end
    end

    private def room(send : SendBuffer) : Int32
      Math.min(@config.send_buffer_size - send.unsent, @config.send_window_size - send.buffered)
    end

    # Wakes who waits to write, once it is worth it.
    private def notify_room(stream : Stream, send : SendBuffer) : Nil
      stream.notify_writable if room(send) >= Math.max(@config.send_buffer_size // 2, 1)
    end

    # Whether everything written, the end included, was sent at least once.
    # :nodoc:
    def stream_sent?(stream : Stream) : Bool
      synchronize do
        send = stream.send || return true
        return true if stream.reset_sent || send.sent_all?
        raise closed_error unless open?
        false
      end
    end

    # Bytes sent since the last call: the stream's own when its flow control
    # window holds it back, the connection's when it waits for its turn.
    # :nodoc:
    def stream_progress(stream : Stream) : UInt64
      synchronize do
        send = stream.send || return 0_u64
        moved = send.blocked?(stream.send_limit) ? send.sent - stream.sent_seen : @sent_data - stream.data_sent_seen
        stream.sent_seen = send.sent
        stream.data_sent_seen = @sent_data
        moved
      end
    end

    # :nodoc:
    def stream_prioritize(stream : Stream, urgency : Int32, whole : Bool) : Nil
      synchronize { @sendable.move(stream, urgency, whole) }
    end

    # :nodoc:
    def stream_finish(stream : Stream) : Nil
      synchronize do
        send = stream.send || return
        return if send.finished? || stream.reset_sent || !open?
        send.finish
        enqueue(stream)
        wake
      end
    end

    # :nodoc:
    def stream_reset(stream : Stream, code : UInt64) : Nil
      synchronize do
        reset(stream, code)
        wake
      end
    end

    private def reset(stream : Stream, code : UInt64) : Nil
      send = stream.send || return
      return if stream.reset_sent || send.complete? || !open?
      stream.reset_sent = code
      @control << Frame::ResetStream.new(stream.id, code, send.sent)
      stream.notify_writable
    end

    # :nodoc:
    def stream_stop(stream : Stream, code : UInt64) : Nil
      synchronize do
        recv = stream.recv || return
        return if stream.stop_sent || stream.recv_done? || !open?
        stream.stop_sent = code
        @control << Frame::StopSending.new(stream.id, code)
        drain(stream)
        wake
      end
    end

    # :nodoc:
    def stream_read_finished?(stream : Stream) : Bool
      synchronize { stream.recv.try(&.finished?) || false }
    end

    # :nodoc:
    def stream_flushed?(stream : Stream) : Bool
      synchronize do
        send = stream.send || return true
        return true if send.flushed? || stream.reset_sent
        raise closed_error unless open?
        false
      end
    end

    # Drops what a stream holds that nobody will read, and gives the peer
    # the flow control credit back.
    private def drain(stream : Stream) : Nil
      recv = stream.recv || return
      buffer = uninitialized UInt8[4096]
      loop do
        count = recv.read(buffer.to_slice)
        break if count == 0
        consumed(stream, count.to_u64)
      end
    end

    # The application read *count* bytes: open the windows when half is used.
    private def consumed(stream : Stream, count : UInt64) : Nil
      @recv_consumed += count
      if @recv_max_data - @recv_consumed < @config.max_data // 2
        @recv_max_data = @recv_consumed + @config.max_data
        @max_data_dirty = true
        wake
      end

      recv = stream.recv || return
      if recv.final_size.nil? && stream.recv_limit - recv.read_offset < stream.recv_window // 2
        widest = @config.max_data // 4 * 3
        stream.recv_window = Math.min(stream.recv_window * 2, widest) if stream.waited? && stream.recv_window < widest
        stream.waited = false
        stream.recv_limit = recv.read_offset + stream.recv_window
        unless stream.limit_dirty?
          stream.limit_dirty = true
          @dirty << stream
        end
        wake
      end
      remove_if_done(stream)
    end

    private def enqueue(stream : Stream) : Nil
      @sendable.push(stream)
    end

    # ------------------------------------------------------------ the frames

    # The stream a frame is about, opened if the peer opens it with this
    # frame; nil when it is closed and forgotten. *receiving* tells which
    # side of the stream the frame is about.
    private def stream_for(id : UInt64, receiving : Bool) : Stream?
      local = (id & 0x1 == 1) == server?
      unidirectional = id & 0x2 != 0
      index = id >> 2

      if local
        opened = unidirectional ? @local_uni : @local_bidi
        raise TransportError.stream_state_error("frame for stream #{id}, which was not opened") if index >= opened
        raise TransportError.stream_state_error("stream #{id} is send-only") if unidirectional && receiving
      else
        raise TransportError.stream_state_error("stream #{id} is receive-only") if unidirectional && !receiving
        opened = unidirectional ? @peer_uni : @peer_bidi
        if index >= opened
          limit = unidirectional ? @max_peer_uni : @max_peer_bidi
          raise TransportError.stream_limit_error("stream #{id} is beyond the limit of #{limit}") if index >= limit
          # opening a stream opens those before it
          (opened..index).each { |i| open_peer_stream((i << 2) | (id & 0x3)) }
          if unidirectional
            @peer_uni = index + 1
          else
            @peer_bidi = index + 1
          end
          select
          when @accept_signal.send(nil)
          else
          end
        end
      end

      @streams[id]?
    end

    private def open_peer_stream(id : UInt64) : Nil
      stream = if id & 0x2 == 0
                 Stream.new(self, id, true, true, @send_limit_peer_bidi, @config.max_stream_data)
               else
                 Stream.new(self, id, false, true, 0_u64, @config.max_stream_data)
               end
      @streams[id] = stream
      @accept_queue << stream
    end

    private def receive_stream(frame : Frame::Stream) : Nil
      stream = stream_for(frame.stream_id, receiving: true) || return
      recv = stream.recv || return
      return if stream.reset_received

      account_received(stream, recv, frame.offset + frame.data.size, 0x08_u64)
      recv.receive(frame.offset, frame.data, frame.fin)
      drain(stream) if stream.stop_sent
      stream.notify_readable
      remove_if_done(stream)
    end

    # Counts data up to *stop* against the stream's and the connection's
    # receive windows.
    private def account_received(stream : Stream, recv : RecvBuffer, stop : UInt64, frame_type : UInt64) : Nil
      if stop > stream.recv_limit
        raise TransportError.flow_control_error("stream #{stream.id} sent more than its window", frame_type)
      end
      return unless stop > recv.highest
      @recv_data += stop - recv.highest
      if @recv_data > @recv_max_data
        raise TransportError.flow_control_error("more data than the connection window", frame_type)
      end
    end

    private def receive_reset_stream(frame : Frame::ResetStream) : Nil
      stream = stream_for(frame.stream_id, receiving: true) || return
      recv = stream.recv || return

      if stream.reset_received || recv.finished?
        recv.reset(frame.final_size) # the final size must still agree
        return
      end

      account_received(stream, recv, frame.final_size, 0x04_u64)
      unread = frame.final_size - recv.read_offset
      recv.reset(frame.final_size)
      stream.reset_received = frame.error_code
      # what will never be read no longer counts against the window
      @recv_consumed += unread
      if @recv_max_data - @recv_consumed < @config.max_data // 2
        @recv_max_data = @recv_consumed + @config.max_data
        @max_data_dirty = true
      end
      stream.notify_readable
      remove_if_done(stream)
    end

    private def receive_stop_sending(frame : Frame::StopSending) : Nil
      stream = stream_for(frame.stream_id, receiving: false) || return
      stream.stop_received ||= frame.error_code
      reset(stream, frame.error_code)
      stream.notify_writable
    end

    private def receive_max_data(frame : Frame::MaxData) : Nil
      return unless frame.maximum > @send_max_data
      @send_max_data = frame.maximum
      @blocked.each { |stream| enqueue(stream) }
      @blocked.clear
    end

    private def receive_max_stream_data(frame : Frame::MaxStreamData) : Nil
      stream = stream_for(frame.stream_id, receiving: false) || return
      return unless frame.maximum > stream.send_limit
      stream.send_limit = frame.maximum
      @blocked.delete(stream)
      enqueue(stream)
    end

    private def receive_max_streams(frame : Frame::MaxStreams) : Nil
      if frame.bidirectional
        @max_local_bidi = frame.maximum if frame.maximum > @max_local_bidi
      else
        @max_local_uni = frame.maximum if frame.maximum > @max_local_uni
      end
    end

    # Forgets a stream once nothing more can happen on it, and lets the peer
    # open another in its place.
    private def remove_if_done(stream : Stream) : Nil
      return if stream.removed? || !(stream.send_done? && stream.recv_done?)
      stream.removed = true
      @streams.delete(stream.id)
      @blocked.delete(stream)
      # a stream nobody accepted yet still takes its place in the queue
      credit(stream) if stream.accepted?
    end

    private def credit(stream : Stream) : Nil
      return if (stream.id & 0x1 == 1) == server?
      if stream.bidirectional?
        @max_peer_bidi += 1
        @max_streams_bidi_dirty = true
      else
        @max_peer_uni += 1
        @max_streams_uni_dirty = true
      end
      wake
    end

    # ----------------------------------------------------- acknowledged, lost

    private def frame_acked(space_id : Space, sent : Recovery::Sent, packet : Recovery::SentPacket) : Nil
      if space_id.application? && !@phase_acked
        first = @phase_first_sent
        @phase_acked = true if first && packet.number >= first
      end

      case sent
      when Recovery::CryptoRange
        @spaces[space_id.value].crypto_send.acked(sent.offset, sent.size, false)
      when Recovery::StreamRange
        stream = @streams[sent.stream_id]? || return
        if send = stream.send
          send.acked(sent.offset, sent.size, sent.fin)
          send.flushed? ? stream.notify_writable : notify_room(stream, send)
        end
        remove_if_done(stream)
      when Frame::ResetStream
        stream = @streams[sent.stream_id]? || return
        stream.reset_acked = true
        remove_if_done(stream)
      when Frame::Ack
        @spaces[space_id.value].acks.acknowledged(sent.largest)
      end
    end

    private def frame_lost(space_id : Space, sent : Recovery::Sent) : Nil
      case sent
      when Recovery::CryptoRange
        @spaces[space_id.value].crypto_send.lost(sent.offset, sent.size, false)
      when Recovery::StreamRange
        stream = @streams[sent.stream_id]? || return
        return if stream.reset_sent
        stream.send.try(&.lost(sent.offset, sent.size, sent.fin))
        enqueue(stream)
      when Frame::ResetStream
        @control << sent if @streams.has_key?(sent.stream_id)
      when Frame::StopSending
        stream = @streams[sent.stream_id]?
        @control << sent if stream && !stream.recv_done?
      when Frame::MaxData
        @max_data_dirty = true
      when Frame::MaxStreamData
        stream = @streams[sent.stream_id]? || return
        if stream.recv.try(&.final_size).nil? && !stream.limit_dirty?
          stream.limit_dirty = true
          @dirty << stream
        end
      when Frame::MaxStreams
        if sent.bidirectional
          @max_streams_bidi_dirty = true
        else
          @max_streams_uni_dirty = true
        end
      when Frame::NewConnectionID
        @control << sent if @local_cids.has_key?(sent.sequence)
      when Frame::RetireConnectionID
        @control << sent
      when Frame::HandshakeDone
        @handshake_done_pending = true
      end
    end
  end
end
