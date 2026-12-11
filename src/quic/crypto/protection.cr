require "./keys"

module QUIC
  module Packet
    # A packet whose protection was removed.
    record Opened, number : UInt64, payload : Bytes, first_byte : UInt8, number_size : Int32

    # Protects a packet: *header* ends with the packet number, which takes
    # *number_size* bytes, and *payload* is the frames. Returns the bytes to
    # send (RFC 9001, sections 5.3 and 5.4).
    #
    # The packet number and the payload must be 4 bytes together, at least,
    # for the header protection sample: pad the payload.
    def self.protect(keys : Crypto::Keys, header : Bytes, number : UInt64, number_size : Int32, payload : Bytes) : Bytes
      if number_size + payload.size < SAMPLE_OFFSET
        raise ArgumentError.new("payload too short to take the header protection sample from")
      end

      packet = Bytes.new(header.size + payload.size + Crypto::TAG_SIZE)
      header.copy_to(packet)
      keys.seal(number, header, payload, packet + header.size)

      number_offset = header.size - number_size
      mask = keys.header_mask(packet[number_offset + SAMPLE_OFFSET, SAMPLE_SIZE])
      packet[0] ^= mask[0] & (packet[0] & 0x80 == 0 ? 0x1f : 0x0f)
      number_size.times { |i| packet[number_offset + i] ^= mask[1 + i] }
      packet
    end

    # Removes the protection of the packet *header* describes, in place in
    # *datagram*. *largest* is the largest packet number received in its
    # number space. Returns nil when the packet is not authentic: it is to be
    # dropped, and *datagram* is not to be read again.
    #
    # The AEAD key of a packet with a short header depends on its key phase
    # bit, which header protection hides: `unmask` it, choose, then `open`.
    def self.unprotect(keys : Crypto::Keys, datagram : Bytes, header : Header, largest : UInt64?) : Opened?
      packet = datagram[0, header.size]
      first, number_size = unmask(keys, packet, header)
      open(keys, packet, header, first, number_size, largest)
    end

    # Decrypts a packet whose header protection `unmask` removed.
    def self.open(keys : Crypto::Keys, packet : Bytes, header : Header, first : UInt8, number_size : Int32, largest : UInt64?) : Opened?
      truncated = 0_u64
      number_size.times { |i| truncated = (truncated << 8) | packet[header.pn_offset + i] }
      number = decode_number(largest, truncated, number_size * 8)

      payload_offset = header.pn_offset + number_size
      payload = keys.open(number, packet[0, payload_offset], packet + payload_offset) || return
      Opened.new(number, payload, first, number_size)
    end

    # Removes the header protection only; returns the first byte and the size
    # of the packet number. Calling it twice puts the protection back.
    def self.unmask(keys : Crypto::Keys, packet : Bytes, header : Header) : {UInt8, Int32}
      mask = keys.header_mask(packet[header.pn_offset + SAMPLE_OFFSET, SAMPLE_SIZE])
      packet[0] ^= mask[0] & (header.type.long? ? 0x0f : 0x1f)
      number_size = (packet[0] & 0x03).to_i + 1
      number_size.times { |i| packet[header.pn_offset + i] ^= mask[1 + i] }
      {packet[0], number_size}
    end
  end
end
