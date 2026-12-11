require "http2/hpack/hpack"
require "./qpack/static_table"
require "./qpack/decoder"
require "./qpack/encoder"

# QPACK, the field compression of HTTP/3 (RFC 9204).
#
# This implementation keeps no dynamic table: it tells its peer that the
# table's capacity is zero, and encodes with the static table and literals
# only. Both are allowed (RFC 9204, section 3.2.3 and 2.1), and leave a peer
# no memory of this endpoint to fill and no stream to block.
module QPACK
  # A field section that cannot be decoded: QPACK_DECOMPRESSION_FAILED.
  class Error < Exception
  end

  # A field section larger than what the decoder accepts.
  class TooLarge < Error
  end

  # The bytes a field counts for against a size limit (RFC 9114, section 4.2.2).
  FIELD_OVERHEAD = 32
end
