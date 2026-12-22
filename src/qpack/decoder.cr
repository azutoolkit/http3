module QPACK
  # Decodes field sections (RFC 9204, section 4.5).
  module Decoder
    # Decodes *block* into name and value pairs, in order.
    #
    # Raises `TooLarge` when the fields count for more than *max_size* bytes
    # (each for its name, its value and 32 bytes), `Error` when the block is
    # not a valid field section, or refers to a dynamic table: there is none.
    def self.decode(block : Bytes, max_size : Int32) : Array({String, String})
      reader = Reader.new(block)
      fields = [] of {String, String}
      size = 0

      # Required Insert Count and Base: both zero without a dynamic table
      required = reader.integer(8)
      raise Error.new("field section needs a dynamic table: there is none") unless required == 0
      reader.integer(7)

      until reader.done?
        byte = reader.peek
        field = if byte & 0x80 != 0
                  raise Error.new("reference to the dynamic table") if byte & 0x40 == 0
                  static(reader.integer(6))
                elsif byte & 0x40 != 0
                  raise Error.new("reference to the dynamic table") if byte & 0x10 == 0
                  name = static(reader.integer(4))[0]
                  {name, reader.string(7, max_size - size)}
                elsif byte & 0x20 != 0
                  name = reader.string(3, max_size - size)
                  {name, reader.string(7, max_size - size - name.bytesize)}
                else
                  # post-base references
                  raise Error.new("reference to the dynamic table")
                end

        size += field[0].bytesize + field[1].bytesize + FIELD_OVERHEAD
        raise TooLarge.new("field section larger than #{max_size} bytes") if size > max_size
        fields << field
      end

      fields
    end

    private def self.static(index : UInt64) : {String, String}
      raise Error.new("static table index #{index}") unless index < STATIC_TABLE.size
      STATIC_TABLE[index]
    end

    # :nodoc:
    struct Reader
      def initialize(@bytes : Bytes)
        @pos = 0
      end

      def done? : Bool
        @pos >= @bytes.size
      end

      def peek : UInt8
        raise Error.new("truncated field section") if done?
        @bytes[@pos]
      end

      def byte : UInt8
        value = peek
        @pos += 1
        value
      end

      # A prefixed integer (RFC 7541, section 5.1), of at most 62 bits.
      def integer(prefix : Int32) : UInt64
        mask = (1_u64 << prefix) - 1
        value = byte.to_u64 & mask
        return value if value < mask

        shift = 0
        loop do
          raise Error.new("integer too large") if shift > 56
          octet = byte
          value += (octet & 0x7f).to_u64 << shift
          shift += 7
          break if octet & 0x80 == 0
        end
        raise Error.new("integer too large") if value > (1_u64 << 62) - 1
        value
      end

      # A string literal whose length has a *prefix*-bit prefix, preceded by
      # the bit that says whether it is Huffman-encoded. Raises `TooLarge`
      # when it holds more than *room* bytes: the check comes before the
      # string is decoded.
      def string(prefix : Int32, room : Int32) : String
        huffman = peek & (1_u8 << prefix) != 0
        length = integer(prefix)
        raise Error.new("truncated string") if length > (@bytes.size - @pos).to_u64
        # what a Huffman string holds is known once decoded: it is no larger
        # than 8/5 of the block, whose size the caller limits
        raise TooLarge.new("field larger than the limit") if room < 0 || (!huffman && length > room.to_u64)

        raw = @bytes[@pos, length.to_i]
        @pos += length.to_i
        text = if huffman
                 begin
                   HTTP2::HPACK::Huffman.decode(raw)
                 rescue ex : HTTP2::HPACK::Error
                   raise Error.new(ex.message)
                 end
               else
                 String.new(raw)
               end
        raise TooLarge.new("field larger than the limit") if text.bytesize > room
        text
      end
    end
  end
end
