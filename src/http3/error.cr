module HTTP3
  # Error codes (RFC 9114, section 8.1; RFC 9204, section 6).
  enum Code : UInt64
    NO_ERROR                   = 0x100
    GENERAL_PROTOCOL_ERROR     = 0x101
    INTERNAL_ERROR             = 0x102
    STREAM_CREATION_ERROR      = 0x103
    CLOSED_CRITICAL_STREAM     = 0x104
    FRAME_UNEXPECTED           = 0x105
    FRAME_ERROR                = 0x106
    EXCESSIVE_LOAD             = 0x107
    ID_ERROR                   = 0x108
    SETTINGS_ERROR             = 0x109
    MISSING_SETTINGS           = 0x10a
    REQUEST_REJECTED           = 0x10b
    REQUEST_CANCELLED          = 0x10c
    REQUEST_INCOMPLETE         = 0x10d
    MESSAGE_ERROR              = 0x10e
    CONNECT_ERROR              = 0x10f
    VERSION_FALLBACK           = 0x110
    QPACK_DECOMPRESSION_FAILED = 0x200
    QPACK_ENCODER_STREAM_ERROR = 0x201
    QPACK_DECODER_STREAM_ERROR = 0x202
  end

  class Error < Exception
    getter code : Code

    def initialize(@code : Code, message : String? = nil)
      super(message || code.to_s)
    end
  end

  # An error that ends the connection.
  class ConnectionError < Error
  end

  # An error that ends one request.
  class StreamError < Error
  end
end
