module HTTP3
  # Frames (RFC 9114, section 7) and the integers they are made of, read
  # from and written to streams.
  # :nodoc:
  module Wire
    DATA         = 0x00_u64
    HEADERS      = 0x01_u64
    CANCEL_PUSH  = 0x03_u64
    SETTINGS     = 0x04_u64
    PUSH_PROMISE = 0x05_u64
    GOAWAY       = 0x07_u64
    MAX_PUSH_ID  = 0x0d_u64

    # RFC 9218, section 7.2: for a request, and for a push.
    PRIORITY_UPDATE      = 0xf0700_u64
    PRIORITY_UPDATE_PUSH = 0xf0701_u64

    # Frame types of HTTP/2 that have no meaning in HTTP/3: receiving one is
    # an error (RFC 9114, section 7.2.8).
    HTTP2_ONLY = {0x02_u64, 0x06_u64, 0x08_u64, 0x09_u64}

    SETTINGS_QPACK_MAX_TABLE_CAPACITY = 0x01_u64
    SETTINGS_MAX_FIELD_SECTION_SIZE   = 0x06_u64
    SETTINGS_QPACK_BLOCKED_STREAMS    = 0x07_u64
    # Settings of HTTP/2 that must not be sent (RFC 9114, section 7.2.4.1).
    SETTINGS_HTTP2_ONLY = {0x02_u64, 0x03_u64, 0x04_u64, 0x05_u64}

    STREAM_CONTROL       = 0x00_u64
    STREAM_PUSH          = 0x01_u64
    STREAM_QPACK_ENCODER = 0x02_u64
    STREAM_QPACK_DECODER = 0x03_u64

    # A QUIC integer, or nil when the stream ended before its first byte.
    # Raises `IO::EOFError` when it ended inside.
    def self.varint?(io : IO) : UInt64?
      first = io.read_byte || return nil
      value = (first & 0x3f).to_u64
      ((1 << (first >> 6)) - 1).times do
        byte = io.read_byte || raise IO::EOFError.new
        value = (value << 8) | byte
      end
      value
    end

    def self.varint(io : IO) : UInt64
      varint?(io) || raise IO::EOFError.new
    end

    # An integer with a prefix of *prefix* bits (RFC 7541, section 5.1) that
    # starts in *first*, as QPACK's streams use them.
    def self.prefixed(io : IO, first : UInt8, prefix : Int32) : UInt64
      mask = (1_u64 << prefix) - 1
      value = first.to_u64 & mask
      return value if value < mask

      shift = 0
      loop do
        raise ArgumentError.new("integer too large") if shift > 56
        byte = io.read_byte || raise IO::EOFError.new
        value += (byte & 0x7f).to_u64 << shift
        shift += 7
        break if byte & 0x80 == 0
      end
      value
    end

    def self.frame(io : IO, type : UInt64, payload : Bytes) : Nil
      QUIC::VarInt.write(io, type)
      QUIC::VarInt.write(io, payload.size)
      io.write(payload)
    end

    def self.frame(type : UInt64, payload : Bytes) : Bytes
      io = IO::Memory.new(payload.size + 16)
      frame(io, type, payload)
      io.to_slice
    end

    def self.varint_frame(type : UInt64, value : UInt64) : Bytes
      payload = IO::Memory.new(8)
      QUIC::VarInt.write(payload, value)
      frame(type, payload.to_slice)
    end
  end
end
