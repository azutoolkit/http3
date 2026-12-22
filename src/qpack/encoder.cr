module QPACK
  # Encodes field sections with the static table and literals (RFC 9204,
  # section 4.5): nothing a decoder must have seen before.
  module Encoder
    # Fields whose values must not be put in a compression table by anyone
    # who forwards them (RFC 9204, section 7.1.3).
    SENSITIVE = {"authorization", "proxy-authorization", "cookie", "set-cookie"}

    def self.encode(fields : Enumerable({String, String})) : Bytes
      io = IO::Memory.new(256)
      encode(io, fields)
      io.to_slice
    end

    def self.encode(io : IO, fields : Enumerable({String, String})) : Nil
      # Required Insert Count 0, Base 0
      io.write_byte(0_u8)
      io.write_byte(0_u8)

      fields.each do |name, value|
        if index = STATIC_FIELDS[{name, value}]?
          integer(io, 0xc0_u8, 6, index)
          next
        end

        never = SENSITIVE.includes?(name)
        if index = STATIC_NAMES[name]?
          integer(io, 0x50_u8 | (never ? 0x20_u8 : 0_u8), 4, index)
        else
          string(io, 0x20_u8 | (never ? 0x10_u8 : 0_u8), 3, name)
        end
        string(io, 0_u8, 7, value)
      end
    end

    # :nodoc:
    def self.integer(io : IO, flags : UInt8, prefix : Int32, value : Int) : Nil
      mask = (1 << prefix) - 1
      if value < mask
        io.write_byte(flags | value.to_u8)
        return
      end

      io.write_byte(flags | mask.to_u8)
      value -= mask
      while value >= 0x80
        io.write_byte(((value & 0x7f) | 0x80).to_u8)
        value >>= 7
      end
      io.write_byte(value.to_u8)
    end

    # A string literal, Huffman-encoded when that is shorter.
    private def self.string(io : IO, flags : UInt8, prefix : Int32, text : String) : Nil
      encoded = HTTP2::HPACK::Huffman.encoded_size(text)
      if encoded < text.bytesize
        integer(io, flags | (1_u8 << prefix), prefix, encoded)
        HTTP2::HPACK::Huffman.encode(io, text)
      else
        integer(io, flags, prefix, text.bytesize)
        io.write(text.to_slice)
      end
    end
  end
end
