require "openssl"
require "./hkdf"

module QUIC
  module Crypto
    # The AEAD algorithms of the TLS 1.3 cipher suites QUIC allows (RFC 9001,
    # section 5.3). TLS_AES_128_CCM_8_SHA256 is forbidden there.
    enum Suite
      AES128GCM
      AES256GCM
      ChaCha20Poly1305

      # From the IANA TLS cipher suite number.
      def self.from_tls(id : UInt16) : Suite
        case id
        when 0x1301 then AES128GCM
        when 0x1302 then AES256GCM
        when 0x1303 then ChaCha20Poly1305
        else             raise Error.new("TLS cipher suite 0x#{id.to_s(16)} cannot protect QUIC packets")
        end
      end

      def key_size : Int32
        aes128_gcm? ? 16 : 32
      end

      def hash : OpenSSL::Algorithm
        aes256_gcm? ? OpenSSL::Algorithm::SHA384 : OpenSSL::Algorithm::SHA256
      end

      # How many packets one key may protect, and how many may fail to open
      # under it, before it must be replaced (RFC 9001, section 6.6).
      def confidentiality_limit : UInt64
        cha_cha20_poly1305? ? UInt64::MAX : 1_u64 << 23
      end

      def integrity_limit : UInt64
        cha_cha20_poly1305? ? 1_u64 << 36 : 1_u64 << 52
      end

      protected def aead_name : String
        case self
        in AES128GCM        then "aes-128-gcm"
        in AES256GCM        then "aes-256-gcm"
        in ChaCha20Poly1305 then "chacha20-poly1305"
        end
      end

      protected def header_name : String
        case self
        in AES128GCM        then "aes-128-ecb"
        in AES256GCM        then "aes-256-ecb"
        in ChaCha20Poly1305 then "chacha20"
        end
      end
    end

    TAG_SIZE = 16
    IV_SIZE  = 12

    # The keys that protect the packets one endpoint sends at one encryption
    # level: the AEAD key and IV, and the header protection key.
    class Keys
      getter suite : Suite
      getter secret : Bytes
      getter key : Bytes
      getter iv : Bytes
      getter header_key : Bytes

      @aead : LibCrypto::EVP_CIPHER_CTX
      @header : LibCrypto::EVP_CIPHER_CTX

      # Derives the keys from a TLS traffic secret (RFC 9001, section 5.1).
      def initialize(@suite : Suite, @secret : Bytes)
        hash = suite.hash
        @key = HKDF.expand_label(hash, secret, "quic key", suite.key_size)
        @iv = HKDF.expand_label(hash, secret, "quic iv", IV_SIZE)
        @header_key = HKDF.expand_label(hash, secret, "quic hp", suite.key_size)
        @aead = Keys.context(suite.aead_name, @key)
        @header = Keys.header_context(suite, @header_key)
      end

      # The keys of the next key phase, for a key update (RFC 9001, section
      # 6.1). The header protection key is not updated.
      def next : Keys
        Keys.new(@suite, HKDF.expand_label(@suite.hash, @secret, "quic ku", @secret.size), @header_key)
      end

      protected def initialize(@suite : Suite, @secret : Bytes, @header_key : Bytes)
        @key = HKDF.expand_label(suite.hash, secret, "quic key", suite.key_size)
        @iv = HKDF.expand_label(suite.hash, secret, "quic iv", IV_SIZE)
        @aead = Keys.context(suite.aead_name, @key)
        @header = Keys.header_context(suite, @header_key)
      end

      def finalize
        LibCrypto.evp_cipher_ctx_free(@aead)
        LibCrypto.evp_cipher_ctx_free(@header)
      end

      protected def self.header_context(suite : Suite, key : Bytes) : LibCrypto::EVP_CIPHER_CTX
        context = context(suite.header_name, key, encrypt: true)
        # one block in, one block out, nothing kept between calls
        LibCrypto.evp_cipher_ctx_set_padding(context, 0)
        context
      end

      protected def self.context(name : String, key : Bytes, encrypt : Bool? = nil) : LibCrypto::EVP_CIPHER_CTX
        cipher = LibCrypto.evp_get_cipherbyname(name)
        raise Error.new("OpenSSL has no #{name}") if cipher.null?
        context = LibCrypto.evp_cipher_ctx_new
        raise Error.new("EVP_CIPHER_CTX_new") if context.null?
        mode = encrypt.nil? ? -1 : (encrypt ? 1 : 0)
        check LibCrypto.evp_cipherinit_ex(context, cipher, nil, key, nil, mode)
        context
      end

      protected def self.check(result : Int32) : Nil
        raise Error.new("OpenSSL cipher operation failed") unless result == 1
      end

      # Encrypts *plaintext* as the payload of packet *number* whose header is
      # *header*. Returns the ciphertext followed by its tag.
      def seal(number : UInt64, header : Bytes, plaintext : Bytes) : Bytes
        output = Bytes.new(plaintext.size + TAG_SIZE)
        seal(number, header, plaintext, output)
        output
      end

      # :ditto: Written to *output*, which holds `plaintext.size + TAG_SIZE` bytes.
      def seal(number : UInt64, header : Bytes, plaintext : Bytes, output : Bytes) : Nil
        raise ArgumentError.new("output too small") if output.size < plaintext.size + TAG_SIZE
        nonce = nonce(number)
        length = 0
        Keys.check LibCrypto.evp_cipherinit_ex(@aead, nil, nil, nil, nonce, 1)
        Keys.check LibCrypto.evp_cipherupdate(@aead, nil, pointerof(length), header, header.size)
        Keys.check LibCrypto.evp_cipherupdate(@aead, output, pointerof(length), plaintext, plaintext.size)
        Keys.check LibCrypto.evp_cipherfinal_ex(@aead, output.to_unsafe + length, pointerof(length))
        Keys.check LibCrypto.evp_cipher_ctx_ctrl(@aead, LibCrypto::EVP_CTRL_GCM_GET_TAG, TAG_SIZE, (output.to_unsafe + plaintext.size).as(Void*))
      end

      # Decrypts the payload of packet *number*, in place. Returns the
      # plaintext, a view of *ciphertext*, or nil when the packet is not
      # authentic.
      def open(number : UInt64, header : Bytes, ciphertext : Bytes) : Bytes?
        return if ciphertext.size < TAG_SIZE
        size = ciphertext.size - TAG_SIZE
        nonce = nonce(number)
        length = 0
        Keys.check LibCrypto.evp_cipherinit_ex(@aead, nil, nil, nil, nonce, 0)
        Keys.check LibCrypto.evp_cipher_ctx_ctrl(@aead, LibCrypto::EVP_CTRL_GCM_SET_TAG, TAG_SIZE, (ciphertext.to_unsafe + size).as(Void*))
        Keys.check LibCrypto.evp_cipherupdate(@aead, nil, pointerof(length), header, header.size)
        Keys.check LibCrypto.evp_cipherupdate(@aead, ciphertext, pointerof(length), ciphertext, size)
        return unless LibCrypto.evp_cipherfinal_ex(@aead, ciphertext.to_unsafe + length, pointerof(length)) == 1
        ciphertext[0, size]
      end

      # The five bytes that mask the first byte and the packet number of a
      # header, from *sample*: 16 bytes of the ciphertext (RFC 9001, section 5.4).
      def header_mask(sample : Bytes) : StaticArray(UInt8, 5)
        raise ArgumentError.new("the sample is 16 bytes") unless sample.size == 16
        mask = StaticArray(UInt8, 5).new(0_u8)
        length = 0

        if @suite.cha_cha20_poly1305?
          # the sample is the block counter and the nonce; five zero bytes are encrypted
          zeros = StaticArray(UInt8, 5).new(0_u8)
          Keys.check LibCrypto.evp_cipherinit_ex(@header, nil, nil, nil, sample, 1)
          Keys.check LibCrypto.evp_cipherupdate(@header, mask.to_unsafe, pointerof(length), zeros.to_unsafe, 5)
        else
          block = uninitialized UInt8[32]
          Keys.check LibCrypto.evp_cipherupdate(@header, block.to_unsafe, pointerof(length), sample, 16)
          block.to_slice[0, 5].copy_to(mask.to_slice)
        end
        mask
      end

      private def nonce(number : UInt64) : StaticArray(UInt8, 12)
        nonce = uninitialized UInt8[12]
        @iv.copy_to(nonce.to_slice)
        8.times { |i| nonce[11 - i] ^= (number >> (8 * i)).to_u8! }
        nonce
      end
    end

    # The keys of the two endpoints at one encryption level.
    record KeyPair, client : Keys, server : Keys

    INITIAL_SALT_V1 = "38762cf7f55934b34d179ae6a4c80cadccbb7f0a".hexbytes

    # The keys of Initial packets, which anyone who sees the client's first
    # destination connection ID can derive (RFC 9001, section 5.2).
    # Compares secrets in a time that does not depend on where they differ.
    def self.same?(a : Bytes, b : Bytes) : Bool
      return false unless a.size == b.size
      difference = 0_u8
      a.size.times { |i| difference |= a.unsafe_fetch(i) ^ b.unsafe_fetch(i) }
      difference == 0
    end

    def self.initial_keys(dcid : ConnectionID) : KeyPair
      hash = OpenSSL::Algorithm::SHA256
      initial = HKDF.extract(hash, INITIAL_SALT_V1, dcid.bytes)
      KeyPair.new(
        client: Keys.new(Suite::AES128GCM, HKDF.expand_label(hash, initial, "client in", 32)),
        server: Keys.new(Suite::AES128GCM, HKDF.expand_label(hash, initial, "server in", 32)),
      )
    end

    RETRY_KEY_V1   = "be0c690b9f66575a1d766b54e368c84e".hexbytes
    RETRY_NONCE_V1 = "461599d35d632bf2239825bb".hexbytes

    # The tag that ends a Retry packet: *packet* is the Retry packet without
    # it, *original_dcid* the destination connection ID of the Initial packet
    # it answers (RFC 9001, section 5.8).
    def self.retry_tag(original_dcid : ConnectionID, packet : Bytes) : Bytes
      pseudo = IO::Memory.new(1 + original_dcid.size + packet.size)
      pseudo.write_byte(original_dcid.size.to_u8)
      pseudo.write(original_dcid.bytes)
      pseudo.write(packet)

      context = Keys.context("aes-128-gcm", RETRY_KEY_V1, encrypt: true)
      begin
        tag = Bytes.new(TAG_SIZE)
        length = 0
        Keys.check LibCrypto.evp_cipherinit_ex(context, nil, nil, nil, RETRY_NONCE_V1, 1)
        Keys.check LibCrypto.evp_cipherupdate(context, nil, pointerof(length), pseudo.to_slice, pseudo.size)
        Keys.check LibCrypto.evp_cipherfinal_ex(context, tag, pointerof(length))
        Keys.check LibCrypto.evp_cipher_ctx_ctrl(context, LibCrypto::EVP_CTRL_GCM_GET_TAG, TAG_SIZE, tag.to_unsafe.as(Void*))
        tag
      ensure
        LibCrypto.evp_cipher_ctx_free(context)
      end
    end
  end
end
