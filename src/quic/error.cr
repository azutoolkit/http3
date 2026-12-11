module QUIC
  class Error < Exception
  end

  # Bytes that are not a QUIC packet or frame: they ended early, or say
  # something impossible. What it means (drop the packet, close the
  # connection) is the caller's to decide.
  class DecodeError < Error
  end

  # An error that closes the connection, sent to the peer in a
  # CONNECTION_CLOSE frame (RFC 9000, section 20.1).
  class TransportError < Error
    enum Code : UInt64
      NO_ERROR                  = 0x00
      INTERNAL_ERROR            = 0x01
      CONNECTION_REFUSED        = 0x02
      FLOW_CONTROL_ERROR        = 0x03
      STREAM_LIMIT_ERROR        = 0x04
      STREAM_STATE_ERROR        = 0x05
      FINAL_SIZE_ERROR          = 0x06
      FRAME_ENCODING_ERROR      = 0x07
      TRANSPORT_PARAMETER_ERROR = 0x08
      CONNECTION_ID_LIMIT_ERROR = 0x09
      PROTOCOL_VIOLATION        = 0x0a
      INVALID_TOKEN             = 0x0b
      APPLICATION_ERROR         = 0x0c
      CRYPTO_BUFFER_EXCEEDED    = 0x0d
      KEY_UPDATE_ERROR          = 0x0e
      AEAD_LIMIT_REACHED        = 0x0f
      NO_VIABLE_PATH            = 0x10
    end

    # The first of the 256 codes that carry a TLS alert (CRYPTO_ERROR).
    CRYPTO_ERROR = 0x0100_u64

    getter code : UInt64
    # The type of the frame that caused the error, when one did.
    getter frame_type : UInt64

    def initialize(code : Code, message : String = "", @frame_type : UInt64 = 0_u64)
      @code = code.value
      super(message)
    end

    def initialize(@code : UInt64, message : String = "", @frame_type : UInt64 = 0_u64)
      super(message)
    end

    # The error for a TLS alert.
    def self.crypto(alert : UInt8, message : String = "") : TransportError
      new(CRYPTO_ERROR + alert, message)
    end

    {% for name in %w(internal_error flow_control_error stream_limit_error stream_state_error final_size_error frame_encoding_error transport_parameter_error connection_id_limit_error protocol_violation invalid_token crypto_buffer_exceeded key_update_error aead_limit_reached) %}
      def self.{{ name.id }}(message : String = "", frame_type : UInt64 = 0_u64) : TransportError
        new(Code::{{ name.upcase.id }}, message, frame_type)
      end
    {% end %}
  end
end
