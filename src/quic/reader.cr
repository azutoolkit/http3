module QUIC
  # Reads the fields of a packet or frame from bytes. Running out of bytes is a
  # `DecodeError`. The slices it returns are views of the bytes it was given:
  # copy what must outlive them.
  class Reader
    getter pos : Int32

    def initialize(@bytes : Bytes, @pos : Int32 = 0)
    end

    def remaining : Int32
      @bytes.size - @pos
    end

    def done? : Bool
      @pos >= @bytes.size
    end

    def peek_byte : UInt8
      raise DecodeError.new("unexpected end") if done?
      @bytes.unsafe_fetch(@pos)
    end

    def read_byte : UInt8
      byte = peek_byte
      @pos += 1
      byte
    end

    def read(size : Int) : Bytes
      raise DecodeError.new("unexpected end") if size < 0 || size > remaining
      slice = @bytes[@pos, size]
      @pos += size.to_i32
      slice
    end

    def skip(size : Int) : Nil
      read(size)
    end

    def read_u16 : UInt16
      IO::ByteFormat::BigEndian.decode(UInt16, read(2))
    end

    def read_u32 : UInt32
      IO::ByteFormat::BigEndian.decode(UInt32, read(4))
    end

    # A variable-length integer (RFC 9000, section 16).
    def read_varint : UInt64
      first = read_byte
      size = 1 << (first >> 6)
      value = (first & 0x3f).to_u64
      (size - 1).times { value = (value << 8) | read_byte }
      value
    end

    # A variable-length integer that counts bytes or items of this very input:
    # more than is left cannot be right, and must not be allocated.
    def read_length : Int32
      length = read_varint
      raise DecodeError.new("length exceeds the input") if length > remaining
      length.to_i32
    end
  end
end
