require "spec"
require "../src/quic"

def hex(string : String) : Bytes
  string.gsub(/\s/, "").hexbytes
end

# The specs that need QUIC's handshake are not there with an older OpenSSL. CI
# sets this, so that a run without them can't pass.
if ENV["REQUIRE_QUIC"]? == "1" && !QUIC::TLS.available?
  abort "OpenSSL #{LibSSL::OPENSSL_VERSION} can't run QUIC's handshake"
end
