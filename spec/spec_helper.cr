require "spec"
require "../src/quic"

def hex(string : String) : Bytes
  string.gsub(/\s/, "").hexbytes
end
