module QUIC
  # The frames of QUIC version 1 (RFC 9000, section 19).
  #
  # `Frame.decode` reads one from a packet payload; a frame that is not
  # well-formed is a `TransportError` (FRAME_ENCODING_ERROR). The `data` of a
  # decoded frame is a view of the payload it was read from.
  abstract struct Frame
    # The most ACK ranges read from one frame. A frame may list as many as fit
    # a packet; nothing useful needs more than this.
    MAX_ACK_RANGES = 256

    abstract def encode(io : IO) : Nil

    # Whether a packet carrying this frame must be acknowledged (RFC 9002,
    # section 2).
    def ack_eliciting? : Bool
      true
    end

    def to_slice : Bytes
      io = IO::Memory.new
      encode(io)
      io.to_slice
    end

    record Padding < Frame, size : Int32 = 1 do
      def encode(io : IO) : Nil
        size.times { io.write_byte(0_u8) }
      end

      def ack_eliciting? : Bool
        false
      end
    end

    record Ping < Frame do
      def encode(io : IO) : Nil
        io.write_byte(0x01_u8)
      end
    end

    # *ranges* are the acknowledged packet numbers, as inclusive
    # `{smallest, largest}` pairs, highest first, apart by at least one number.
    record Ack < Frame, ranges : Array({UInt64, UInt64}), delay : UInt64 = 0_u64, ecn : {UInt64, UInt64, UInt64}? = nil do
      def largest : UInt64
        ranges.first[1]
      end

      def encode(io : IO) : Nil
        io.write_byte(ecn ? 0x03_u8 : 0x02_u8)
        VarInt.write(io, largest)
        VarInt.write(io, delay)
        VarInt.write(io, ranges.size - 1)
        VarInt.write(io, ranges.first[1] - ranges.first[0])
        ranges.each_cons_pair do |above, below|
          VarInt.write(io, above[0] - below[1] - 2)
          VarInt.write(io, below[1] - below[0])
        end
        ecn.try &.each { |count| VarInt.write(io, count) }
      end

      def ack_eliciting? : Bool
        false
      end
    end

    record ResetStream < Frame, stream_id : UInt64, error_code : UInt64, final_size : UInt64 do
      def encode(io : IO) : Nil
        io.write_byte(0x04_u8)
        VarInt.write(io, stream_id)
        VarInt.write(io, error_code)
        VarInt.write(io, final_size)
      end
    end

    record StopSending < Frame, stream_id : UInt64, error_code : UInt64 do
      def encode(io : IO) : Nil
        io.write_byte(0x05_u8)
        VarInt.write(io, stream_id)
        VarInt.write(io, error_code)
      end
    end

    record Crypto < Frame, offset : UInt64, data : Bytes do
      def encode(io : IO) : Nil
        io.write_byte(0x06_u8)
        VarInt.write(io, offset)
        VarInt.write(io, data.size)
        io.write(data)
      end

      # The bytes a CRYPTO frame takes around its data.
      def self.overhead(offset : UInt64, size : Int32) : Int32
        1 + VarInt.size(offset) + VarInt.size(size)
      end
    end

    record NewToken < Frame, token : Bytes do
      def encode(io : IO) : Nil
        io.write_byte(0x07_u8)
        VarInt.write(io, token.size)
        io.write(token)
      end
    end

    record Stream < Frame, stream_id : UInt64, offset : UInt64, data : Bytes, fin : Bool = false do
      # Always written with its length, so other frames can follow.
      def encode(io : IO) : Nil
        type = 0x08 | 0x02
        type |= 0x04 if offset > 0
        type |= 0x01 if fin
        io.write_byte(type.to_u8)
        VarInt.write(io, stream_id)
        VarInt.write(io, offset) if offset > 0
        VarInt.write(io, data.size)
        io.write(data)
      end

      # The bytes a STREAM frame takes around its data.
      def self.overhead(stream_id : UInt64, offset : UInt64, size : Int32) : Int32
        1 + VarInt.size(stream_id) + (offset > 0 ? VarInt.size(offset) : 0) + VarInt.size(size)
      end
    end

    record MaxData < Frame, maximum : UInt64 do
      def encode(io : IO) : Nil
        io.write_byte(0x10_u8)
        VarInt.write(io, maximum)
      end
    end

    record MaxStreamData < Frame, stream_id : UInt64, maximum : UInt64 do
      def encode(io : IO) : Nil
        io.write_byte(0x11_u8)
        VarInt.write(io, stream_id)
        VarInt.write(io, maximum)
      end
    end

    record MaxStreams < Frame, bidirectional : Bool, maximum : UInt64 do
      def encode(io : IO) : Nil
        io.write_byte(bidirectional ? 0x12_u8 : 0x13_u8)
        VarInt.write(io, maximum)
      end
    end

    record DataBlocked < Frame, limit : UInt64 do
      def encode(io : IO) : Nil
        io.write_byte(0x14_u8)
        VarInt.write(io, limit)
      end
    end

    record StreamDataBlocked < Frame, stream_id : UInt64, limit : UInt64 do
      def encode(io : IO) : Nil
        io.write_byte(0x15_u8)
        VarInt.write(io, stream_id)
        VarInt.write(io, limit)
      end
    end

    record StreamsBlocked < Frame, bidirectional : Bool, limit : UInt64 do
      def encode(io : IO) : Nil
        io.write_byte(bidirectional ? 0x16_u8 : 0x17_u8)
        VarInt.write(io, limit)
      end
    end

    record NewConnectionID < Frame, sequence : UInt64, retire_prior_to : UInt64, connection_id : ConnectionID, reset_token : Bytes do
      def encode(io : IO) : Nil
        io.write_byte(0x18_u8)
        VarInt.write(io, sequence)
        VarInt.write(io, retire_prior_to)
        io.write_byte(connection_id.size.to_u8)
        io.write(connection_id.bytes)
        io.write(reset_token)
      end
    end

    record RetireConnectionID < Frame, sequence : UInt64 do
      def encode(io : IO) : Nil
        io.write_byte(0x19_u8)
        VarInt.write(io, sequence)
      end
    end

    record PathChallenge < Frame, data : Bytes do
      def encode(io : IO) : Nil
        io.write_byte(0x1a_u8)
        io.write(data)
      end
    end

    record PathResponse < Frame, data : Bytes do
      def encode(io : IO) : Nil
        io.write_byte(0x1b_u8)
        io.write(data)
      end
    end

    # *frame_type* is nil when the application closed the connection (type
    # 0x1d), else the type of the frame the transport error is about.
    record ConnectionClose < Frame, error_code : UInt64, frame_type : UInt64? = 0_u64, reason : String = "" do
      def application? : Bool
        frame_type.nil?
      end

      def encode(io : IO) : Nil
        io.write_byte(application? ? 0x1d_u8 : 0x1c_u8)
        VarInt.write(io, error_code)
        frame_type.try { |type| VarInt.write(io, type) }
        VarInt.write(io, reason.bytesize)
        io.write(reason.to_slice)
      end

      def ack_eliciting? : Bool
        false
      end
    end

    record HandshakeDone < Frame do
      def encode(io : IO) : Nil
        io.write_byte(0x1e_u8)
      end
    end

    STREAM_ID_MAX    = VarInt::MAX
    STREAM_COUNT_MAX = 1_u64 << 60
    RESET_TOKEN_SIZE = 16

    # Reads the next frame of a packet payload.
    def self.decode(reader : Reader) : Frame
      type = reader.read_varint
      decode(reader, type)
    rescue ex : DecodeError
      raise TransportError.frame_encoding_error(ex.message || "malformed frame", type || 0_u64)
    end

    private def self.decode(reader : Reader, type : UInt64) : Frame
      case type
      when 0x00
        size = 1
        while !reader.done? && reader.peek_byte == 0
          reader.read_byte
          size += 1
        end
        Padding.new(size)
      when 0x01       then Ping.new
      when 0x02, 0x03 then decode_ack(reader, ecn: type == 0x03)
      when 0x04       then ResetStream.new(reader.read_varint, reader.read_varint, reader.read_varint)
      when 0x05       then StopSending.new(reader.read_varint, reader.read_varint)
      when 0x06
        offset = reader.read_varint
        data = reader.read(reader.read_length)
        raise DecodeError.new("CRYPTO data beyond the largest offset") if offset + data.size > VarInt::MAX
        Crypto.new(offset, data)
      when 0x07
        token = reader.read(reader.read_length)
        raise DecodeError.new("empty NEW_TOKEN") if token.empty?
        NewToken.new(token)
      when 0x08..0x0f
        stream_id = reader.read_varint
        offset = type & 0x04 != 0 ? reader.read_varint : 0_u64
        data = type & 0x02 != 0 ? reader.read(reader.read_length) : reader.read(reader.remaining)
        raise DecodeError.new("STREAM data beyond the largest offset") if offset + data.size > VarInt::MAX
        Stream.new(stream_id, offset, data, fin: type & 0x01 != 0)
      when 0x10 then MaxData.new(reader.read_varint)
      when 0x11 then MaxStreamData.new(reader.read_varint, reader.read_varint)
      when 0x12, 0x13
        maximum = reader.read_varint
        raise DecodeError.new("MAX_STREAMS above 2^60") if maximum > STREAM_COUNT_MAX
        MaxStreams.new(type == 0x12, maximum)
      when 0x14 then DataBlocked.new(reader.read_varint)
      when 0x15 then StreamDataBlocked.new(reader.read_varint, reader.read_varint)
      when 0x16, 0x17
        limit = reader.read_varint
        raise DecodeError.new("STREAMS_BLOCKED above 2^60") if limit > STREAM_COUNT_MAX
        StreamsBlocked.new(type == 0x16, limit)
      when 0x18
        sequence = reader.read_varint
        retire_prior_to = reader.read_varint
        raise DecodeError.new("NEW_CONNECTION_ID retires what it issues") if retire_prior_to > sequence
        size = reader.read_byte
        raise DecodeError.new("NEW_CONNECTION_ID of #{size} bytes") unless 1 <= size <= ConnectionID::MAX_SIZE
        NewConnectionID.new(sequence, retire_prior_to, ConnectionID.new(reader.read(size)), reader.read(RESET_TOKEN_SIZE).dup)
      when 0x19 then RetireConnectionID.new(reader.read_varint)
      when 0x1a then PathChallenge.new(reader.read(8))
      when 0x1b then PathResponse.new(reader.read(8))
      when 0x1c, 0x1d
        error_code = reader.read_varint
        frame_type = type == 0x1c ? reader.read_varint : nil
        reason = String.new(reader.read(reader.read_length)).scrub
        ConnectionClose.new(error_code, frame_type, reason)
      when 0x1e then HandshakeDone.new
      else
        raise DecodeError.new("unknown frame type 0x#{type.to_s(16)}")
      end
    end

    private def self.decode_ack(reader : Reader, ecn : Bool) : Ack
      largest = reader.read_varint
      delay = reader.read_varint
      count = reader.read_varint
      first = reader.read_varint
      raise DecodeError.new("ACK range below packet number 0") if first > largest

      ranges = [{largest - first, largest}]
      smallest = largest - first

      count.times do |i|
        gap = reader.read_varint
        length = reader.read_varint
        raise DecodeError.new("ACK range below packet number 0") if gap + 2 > smallest
        top = smallest - gap - 2
        raise DecodeError.new("ACK range below packet number 0") if length > top
        smallest = top - length
        # the ranges past the limit are read, to stay in step, and dropped:
        # they acknowledge the oldest packets, long dealt with
        ranges << {smallest, top} if i < MAX_ACK_RANGES - 1
      end

      counts = ecn ? {reader.read_varint, reader.read_varint, reader.read_varint} : nil
      Ack.new(ranges, delay, counts)
    end
  end
end
