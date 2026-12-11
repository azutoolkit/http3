module QUIC
  # A connection ID: up to 20 bytes in QUIC version 1, up to 255 in a packet of
  # a version this endpoint only answers with a Version Negotiation packet.
  struct ConnectionID
    MAX_SIZE = 20

    getter bytes : Bytes

    EMPTY = new(Bytes.empty)

    # Copies *bytes*: an ID outlives the datagram it was read from.
    def initialize(bytes : Bytes)
      raise ArgumentError.new("connection ID of #{bytes.size} bytes") if bytes.size > 255
      @bytes = bytes.dup
    end

    def self.random(size : Int32 = 8) : ConnectionID
      new(Random::Secure.random_bytes(size))
    end

    def size : Int32
      @bytes.size
    end

    def empty? : Bool
      @bytes.empty?
    end

    def_equals_and_hash @bytes

    def to_s(io : IO) : Nil
      io << @bytes.hexstring
    end

    def inspect(io : IO) : Nil
      io << "#<QUIC::ConnectionID " << @bytes.hexstring << '>'
    end
  end
end
