module QUIC
  # The transport parameters an endpoint declares in its TLS handshake
  # (RFC 9000, section 18).
  struct TransportParameters
    DEFAULT_MAX_UDP_PAYLOAD_SIZE       = 65_527_u64
    DEFAULT_ACK_DELAY_EXPONENT         =      3_u64
    DEFAULT_MAX_ACK_DELAY              =     25_u64
    DEFAULT_ACTIVE_CONNECTION_ID_LIMIT =      2_u64

    # Largest encoding this endpoint reads: the defined parameters take less
    # than 300 bytes, the rest is for extensions and greasing.
    MAX_SIZE = 4096

    property original_destination_connection_id : ConnectionID?
    # Milliseconds; 0 means none.
    property max_idle_timeout : UInt64 = 0_u64
    property stateless_reset_token : Bytes?
    property max_udp_payload_size : UInt64 = DEFAULT_MAX_UDP_PAYLOAD_SIZE
    property initial_max_data : UInt64 = 0_u64
    property initial_max_stream_data_bidi_local : UInt64 = 0_u64
    property initial_max_stream_data_bidi_remote : UInt64 = 0_u64
    property initial_max_stream_data_uni : UInt64 = 0_u64
    property initial_max_streams_bidi : UInt64 = 0_u64
    property initial_max_streams_uni : UInt64 = 0_u64
    property ack_delay_exponent : UInt64 = DEFAULT_ACK_DELAY_EXPONENT
    # Milliseconds.
    property max_ack_delay : UInt64 = DEFAULT_MAX_ACK_DELAY
    property? disable_active_migration : Bool = false
    # Kept as received: this implementation never migrates to it.
    property preferred_address : Bytes?
    property active_connection_id_limit : UInt64 = DEFAULT_ACTIVE_CONNECTION_ID_LIMIT
    property initial_source_connection_id : ConnectionID?
    property retry_source_connection_id : ConnectionID?

    def initialize
    end

    def to_slice : Bytes
      io = IO::Memory.new(128)
      encode(io)
      io.to_slice
    end

    def encode(io : IO) : Nil
      write(io, 0x00, original_destination_connection_id)
      write(io, 0x01, max_idle_timeout, 0_u64)
      write(io, 0x02, stateless_reset_token)
      write(io, 0x03, max_udp_payload_size, DEFAULT_MAX_UDP_PAYLOAD_SIZE)
      write(io, 0x04, initial_max_data, 0_u64)
      write(io, 0x05, initial_max_stream_data_bidi_local, 0_u64)
      write(io, 0x06, initial_max_stream_data_bidi_remote, 0_u64)
      write(io, 0x07, initial_max_stream_data_uni, 0_u64)
      write(io, 0x08, initial_max_streams_bidi, 0_u64)
      write(io, 0x09, initial_max_streams_uni, 0_u64)
      write(io, 0x0a, ack_delay_exponent, DEFAULT_ACK_DELAY_EXPONENT)
      write(io, 0x0b, max_ack_delay, DEFAULT_MAX_ACK_DELAY)
      write(io, 0x0c, Bytes.empty) if disable_active_migration?
      write(io, 0x0d, preferred_address)
      write(io, 0x0e, active_connection_id_limit, DEFAULT_ACTIVE_CONNECTION_ID_LIMIT)
      write(io, 0x0f, initial_source_connection_id)
      write(io, 0x10, retry_source_connection_id)
    end

    private def write(io, id : Int32, value : UInt64, default : UInt64) : Nil
      return if value == default
      VarInt.write(io, id)
      VarInt.write(io, VarInt.size(value))
      VarInt.write(io, value)
    end

    private def write(io, id : Int32, value : ConnectionID?) : Nil
      write(io, id, value.bytes) if value
    end

    private def write(io, id : Int32, value : Bytes?) : Nil
      return unless value
      VarInt.write(io, id)
      VarInt.write(io, value.size)
      io.write(value)
    end

    # Reads the parameters a peer sent. *from_client* tells whose they are: a
    # client must not send the parameters only a server has.
    #
    # Raises `TransportError` (TRANSPORT_PARAMETER_ERROR) when they are
    # malformed, repeated or out of range.
    def self.decode(bytes : Bytes, from_client : Bool) : TransportParameters
      raise TransportError.transport_parameter_error("transport parameters of #{bytes.size} bytes") if bytes.size > MAX_SIZE

      params = new
      seen = Set(UInt64).new
      reader = Reader.new(bytes)

      until reader.done?
        id = reader.read_varint
        value = Reader.new(reader.read(reader.read_length))
        raise TransportError.transport_parameter_error("transport parameter 0x#{id.to_s(16)} sent twice") unless seen.add?(id)
        params.read(id, value, from_client)
      end

      params
    rescue ex : DecodeError
      raise TransportError.transport_parameter_error(ex.message || "malformed transport parameters")
    end

    protected def read(id : UInt64, value : Reader, from_client : Bool) : Nil
      case id
      when 0x00 then @original_destination_connection_id = server_only(id, from_client) { connection_id(value) }
      when 0x01 then @max_idle_timeout = integer(value)
      when 0x02
        @stateless_reset_token = server_only(id, from_client) do
          invalid("stateless_reset_token of #{value.remaining} bytes") unless value.remaining == 16
          value.read(16).dup
        end
      when 0x03
        @max_udp_payload_size = integer(value)
        invalid("max_udp_payload_size below 1200") if @max_udp_payload_size < 1200
      when 0x04 then @initial_max_data = integer(value)
      when 0x05 then @initial_max_stream_data_bidi_local = integer(value)
      when 0x06 then @initial_max_stream_data_bidi_remote = integer(value)
      when 0x07 then @initial_max_stream_data_uni = integer(value)
      when 0x08 then @initial_max_streams_bidi = stream_count(value)
      when 0x09 then @initial_max_streams_uni = stream_count(value)
      when 0x0a
        @ack_delay_exponent = integer(value)
        invalid("ack_delay_exponent above 20") if @ack_delay_exponent > 20
      when 0x0b
        @max_ack_delay = integer(value)
        invalid("max_ack_delay of 2^14 ms or more") if @max_ack_delay >= 1 << 14
      when 0x0c
        invalid("disable_active_migration with a value") unless value.done?
        @disable_active_migration = true
      when 0x0d
        @preferred_address = server_only(id, from_client) do
          # IPv4 address and port, IPv6 address and port, connection ID, reset token
          invalid("preferred_address too short") if value.remaining < 4 + 2 + 16 + 2 + 1 + 16
          value.read(value.remaining).dup
        end
      when 0x0e
        @active_connection_id_limit = integer(value)
        invalid("active_connection_id_limit below 2") if @active_connection_id_limit < 2
      when 0x0f then @initial_source_connection_id = connection_id(value)
      when 0x10 then @retry_source_connection_id = server_only(id, from_client) { connection_id(value) }
      else
        # unknown parameters are ignored (RFC 9000, section 7.4.2)
      end
    end

    private def server_only(id, from_client, &)
      invalid("a client sent the server's transport parameter 0x#{id.to_s(16)}") if from_client
      yield
    end

    private def integer(value : Reader) : UInt64
      number = value.read_varint
      invalid("transport parameter longer than its integer") unless value.done?
      number
    end

    private def stream_count(value : Reader) : UInt64
      count = integer(value)
      invalid("initial_max_streams above 2^60") if count > Frame::STREAM_COUNT_MAX
      count
    end

    private def connection_id(value : Reader) : ConnectionID
      invalid("connection ID of #{value.remaining} bytes") if value.remaining > ConnectionID::MAX_SIZE
      ConnectionID.new(value.read(value.remaining))
    end

    private def invalid(message : String) : NoReturn
      raise TransportError.transport_parameter_error(message)
    end
  end
end
