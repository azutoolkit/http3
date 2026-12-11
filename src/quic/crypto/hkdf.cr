require "openssl/hmac"

module QUIC
  module Crypto
    # HKDF (RFC 5869) and the TLS 1.3 label construction QUIC derives its
    # packet protection keys with (RFC 8446, section 7.1; RFC 9001, section 5.1).
    module HKDF
      def self.extract(algorithm : OpenSSL::Algorithm, salt : Bytes, input : Bytes) : Bytes
        OpenSSL::HMAC.digest(algorithm, salt, input)
      end

      def self.expand(algorithm : OpenSSL::Algorithm, secret : Bytes, info : Bytes, size : Int32) : Bytes
        output = IO::Memory.new(size)
        block = Bytes.empty
        counter = 1_u8

        while output.pos < size
          input = IO::Memory.new(block.size + info.size + 1)
          input.write(block)
          input.write(info)
          input.write_byte(counter)
          block = OpenSSL::HMAC.digest(algorithm, secret, input.to_slice)
          output.write(block)
          counter += 1
        end

        output.to_slice[0, size]
      end

      # HKDF-Expand-Label with an empty context.
      def self.expand_label(algorithm : OpenSSL::Algorithm, secret : Bytes, label : String, size : Int32) : Bytes
        info = IO::Memory.new(4 + 6 + label.bytesize)
        info.write_bytes(size.to_u16, IO::ByteFormat::BigEndian)
        info.write_byte((6 + label.bytesize).to_u8)
        info << "tls13 " << label
        info.write_byte(0_u8)
        expand(algorithm, secret, info.to_slice, size)
      end
    end
  end
end
