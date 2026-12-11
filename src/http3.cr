require "http/server"
require "http2/fields"
require "http2/budget"
require "./quic"
require "./qpack"
require "./http3/error"
require "./http3/wire"
require "./http3/config"
require "./http3/body"
require "./http3/response"
require "./http3/session"
require "./http3/server"

# HTTP/3 (RFC 9114): HTTP over QUIC streams. A server only.
module HTTP3
  Log = ::Log.for("http3")

  ALPN = "h3"
end
