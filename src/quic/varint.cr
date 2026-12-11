module QUIC
  # Variable-length integers (RFC 9000, section 16): 1, 2, 4 or 8 bytes for
  # values of up to 62 bits.
  module VarInt
    MAX = (1_u64 << 62) - 1

    def self.size(value : Int) : Int32
      case value
      when 0..63                 then 1
      when 64..16_383            then 2
      when 16_384..1_073_741_823 then 4
      else
        raise ArgumentError.new("#{value} does not fit a QUIC integer") if value < 0 || value > MAX
        8
      end
    end

    # Writes *value* in the fewest bytes, or in exactly *size* bytes (1, 2, 4
    # or 8) when a field is reserved before its value is known.
    def self.write(io : IO, value : Int, size : Int32 = size(value)) : Nil
      value = value.to_u64
      raise ArgumentError.new("#{value} does not fit #{size} bytes") if size < self.size(value)

      case size
      when 1 then io.write_byte(value.to_u8)
      when 2 then io.write_bytes(value.to_u16 | 0x4000_u16, IO::ByteFormat::BigEndian)
      when 4 then io.write_bytes(value.to_u32 | 0x8000_0000_u32, IO::ByteFormat::BigEndian)
      when 8 then io.write_bytes(value | 0xc000_0000_0000_0000_u64, IO::ByteFormat::BigEndian)
      else        raise ArgumentError.new("a QUIC integer takes 1, 2, 4 or 8 bytes, not #{size}")
      end
    end
  end
end
