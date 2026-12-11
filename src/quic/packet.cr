module QUIC
  # Packet headers (RFC 9000, section 17; RFC 8999 for what holds in every
  # version).
  module Packet
    enum Type
      Initial
      ZeroRTT
      Handshake
      Retry
      OneRTT
      VersionNegotiation
      # A long header packet of a version this endpoint does not speak: only
      # the version and the connection IDs can be read.
      Unsupported

      def long? : Bool
        !one_rtt?
      end
    end

    # The tag that ends a Retry packet (RFC 9001, section 5.8).
    RETRY_TAG_SIZE = 16

    # The smallest packet a header-protection sample can be taken from: a
    # 4-byte packet number field and a 16-byte sample (RFC 9001, section 5.4.2).
    SAMPLE_OFFSET =  4
    SAMPLE_SIZE   = 16

    # What can be read of a packet before its protection is removed.
    struct Header
      getter type : Type
      getter version : UInt32
      getter dcid : ConnectionID
      getter scid : ConnectionID
      # The address validation token of an Initial packet, the token of a
      # Retry packet.
      getter token : Bytes
      # Where the packet number field starts. 0 when the type has none.
      getter pn_offset : Int32
      # The bytes of this packet in its datagram: more packets may follow.
      getter size : Int32
      # The versions a Version Negotiation packet lists.
      getter versions : Array(UInt32)

      def initialize(@type, @version, @dcid, @scid = ConnectionID::EMPTY, @token = Bytes.empty,
                     @pn_offset = 0, @size = 0, @versions = [] of UInt32)
      end
    end

    # Reads the header of the first packet in *datagram*. Packets with a short
    # header do not say how long their destination connection ID is: it is
    # *dcid_size*, the size of the IDs this endpoint gives out.
    #
    # Raises `DecodeError` when the bytes are not a packet: it must be dropped,
    # with what follows it in the datagram.
    def self.parse(datagram : Bytes, dcid_size : Int32) : Header
      reader = Reader.new(datagram)
      first = reader.read_byte
      return parse_short(reader, first, datagram.size, dcid_size) if first & 0x80 == 0

      version = reader.read_u32
      dcid = ConnectionID.new(reader.read(reader.read_byte))
      scid = ConnectionID.new(reader.read(reader.read_byte))

      if version == 0
        versions = [] of UInt32
        while reader.remaining >= 4
          versions << reader.read_u32
        end
        return Header.new(Type::VersionNegotiation, version, dcid, scid, size: datagram.size, versions: versions)
      end

      unless version == VERSION_1
        return Header.new(Type::Unsupported, version, dcid, scid, size: datagram.size)
      end

      raise DecodeError.new("fixed bit is not set") if first & 0x40 == 0
      if dcid.size > ConnectionID::MAX_SIZE || scid.size > ConnectionID::MAX_SIZE
        raise DecodeError.new("connection ID longer than 20 bytes")
      end

      case (first >> 4) & 0x3
      when 0 then parse_numbered(reader, Type::Initial, version, dcid, scid, reader.read(reader.read_length))
      when 1 then parse_numbered(reader, Type::ZeroRTT, version, dcid, scid, Bytes.empty)
      when 2 then parse_numbered(reader, Type::Handshake, version, dcid, scid, Bytes.empty)
      else
        raise DecodeError.new("Retry packet without an integrity tag") if reader.remaining < RETRY_TAG_SIZE
        token = reader.read(reader.remaining - RETRY_TAG_SIZE)
        Header.new(Type::Retry, version, dcid, scid, token, size: datagram.size)
      end
    end

    private def self.parse_numbered(reader, type, version, dcid, scid, token) : Header
      length = reader.read_length
      raise DecodeError.new("packet too short to be protected") if length < SAMPLE_OFFSET + SAMPLE_SIZE
      Header.new(type, version, dcid, scid, token, pn_offset: reader.pos, size: reader.pos + length)
    end

    private def self.parse_short(reader, first, size, dcid_size) : Header
      raise DecodeError.new("fixed bit is not set") if first & 0x40 == 0
      dcid = ConnectionID.new(reader.read(dcid_size))
      raise DecodeError.new("packet too short to be protected") if reader.remaining < SAMPLE_OFFSET + SAMPLE_SIZE
      Header.new(Type::OneRTT, VERSION_1, dcid, pn_offset: reader.pos, size: size)
    end

    # The full packet number for the *truncated* one a packet carries in
    # *bits* bits, given the *largest* number received so far, or nil when
    # none was (RFC 9000, appendix A.3).
    def self.decode_number(largest : UInt64?, truncated : UInt64, bits : Int32) : UInt64
      expected = largest ? largest + 1 : 0_u64
      window = 1_u64 << bits
      half = window // 2
      candidate = (expected & ~(window - 1)) | truncated

      if candidate + half <= expected && candidate < (1_u64 << 62) - window
        candidate + window
      elsif candidate > expected + half && candidate >= window
        candidate - window
      else
        candidate
      end
    end

    # How many bytes the packet number *number* takes when the peer has
    # acknowledged everything up to *acked* (RFC 9000, appendix A.2): twice the
    # range of numbers it may not have seen must fit.
    def self.number_size(number : UInt64, acked : UInt64?) : Int32
      unacked = acked ? number - acked : number + 1
      case unacked
      when .< 0x80      then 1
      when .< 0x8000    then 2
      when .< 0x80_0000 then 3
      else                   4
      end
    end

    # Writes a long header up to its Length field, which is left to the caller
    # with the packet number: both depend on the payload.
    def self.write_long(io : IO, type : Type, dcid : ConnectionID, scid : ConnectionID, number_size : Int32,
                        token : Bytes = Bytes.empty, version : UInt32 = VERSION_1) : Nil
      bits = case type
             when .initial?   then 0
             when .zero_rtt?  then 1
             when .handshake? then 2
             else                  raise ArgumentError.new("#{type} packets are not written this way")
             end
      io.write_byte((0xc0 | (bits << 4) | (number_size - 1)).to_u8)
      io.write_bytes(version, IO::ByteFormat::BigEndian)
      io.write_byte(dcid.size.to_u8)
      io.write(dcid.bytes)
      io.write_byte(scid.size.to_u8)
      io.write(scid.bytes)
      if type.initial?
        VarInt.write(io, token.size)
        io.write(token)
      end
    end

    # Writes a short header up to its packet number.
    def self.write_short(io : IO, dcid : ConnectionID, number_size : Int32, key_phase : Bool = false, spin : Bool = false) : Nil
      first = 0x40 | (number_size - 1)
      first |= 0x04 if key_phase
      first |= 0x20 if spin
      io.write_byte(first.to_u8)
      io.write(dcid.bytes)
    end

    # Writes the low *size* bytes of *number*.
    def self.write_number(io : IO, number : UInt64, size : Int32) : Nil
      size.times { |i| io.write_byte((number >> (8 * (size - 1 - i))).to_u8!) }
    end

    # A Version Negotiation packet answering a packet from *dcid* to *scid*
    # (RFC 9000, section 17.2.1): the IDs are swapped.
    def self.version_negotiation(dcid : ConnectionID, scid : ConnectionID, versions : Array(UInt32) = SUPPORTED_VERSIONS) : Bytes
      io = IO::Memory.new(7 + dcid.size + scid.size + 4 * versions.size)
      io.write_byte(0x80_u8 | Random::Secure.rand(0x80).to_u8)
      io.write_bytes(0_u32, IO::ByteFormat::BigEndian)
      io.write_byte(scid.size.to_u8)
      io.write(scid.bytes)
      io.write_byte(dcid.size.to_u8)
      io.write(dcid.bytes)
      versions.each { |version| io.write_bytes(version, IO::ByteFormat::BigEndian) }
      io.to_slice
    end
  end
end
