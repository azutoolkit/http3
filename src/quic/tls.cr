require "openssl"

module QUIC
  # The TLS 1.3 handshake of a QUIC connection (RFC 9001, section 4).
  #
  # TLS runs without its record layer: handshake messages travel in CRYPTO
  # frames, and the secrets TLS derives become the keys that protect packets.
  # OpenSSL does the handshake through the callbacks it offers to QUIC
  # implementations since 3.5; older versions cannot, and `Session.new` says so.
  module TLS
    # The encryption levels, numbered as OpenSSL numbers them.
    enum Level
      Initial     = 0
      EarlyData   = 1
      Handshake   = 2
      Application = 3
    end

    # A traffic secret TLS derived: the keys to read (`write?` false) or to
    # write the packets of a level.
    record Secret, level : Level, write : Bool, suite : Crypto::Suite, secret : Bytes do
      def write? : Bool
        write
      end

      def keys : Crypto::Keys
        Crypto::Keys.new(suite, secret)
      end
    end

    class UnsupportedError < Error
    end

    # Whether the OpenSSL this program is built with can do a QUIC handshake.
    def self.available? : Bool
      {{ compare_versions(LibSSL::OPENSSL_VERSION, "3.5.0") >= 0 }}
    end

    NO_APPLICATION_PROTOCOL = 120_u8
    HANDSHAKE_FAILURE       =  40_u8
    MISSING_EXTENSION       = 109_u8
    INTERNAL_ERROR          =  80_u8

    {% if compare_versions(LibSSL::OPENSSL_VERSION, "3.5.0") >= 0 %}
      # :nodoc:
      lib Lib
        struct Dispatch
          function_id : LibC::Int
          function : Void*
        end

        FUNC_CRYPTO_SEND          = 2001
        FUNC_CRYPTO_RECV_RCD      = 2002
        FUNC_CRYPTO_RELEASE_RCD   = 2003
        FUNC_YIELD_SECRET         = 2004
        FUNC_GOT_TRANSPORT_PARAMS = 2005
        FUNC_ALERT                = 2006

        fun set_quic_tls_cbs = SSL_set_quic_tls_cbs(ssl : LibSSL::SSL, dispatch : Dispatch*, arg : Void*) : LibC::Int
        fun set_quic_tls_transport_params = SSL_set_quic_tls_transport_params(ssl : LibSSL::SSL, params : UInt8*, size : LibC::SizeT) : LibC::Int
        fun set_accept_state = SSL_set_accept_state(ssl : LibSSL::SSL) : Void
        fun set_connect_state = SSL_set_connect_state(ssl : LibSSL::SSL) : Void
        fun do_handshake = SSL_do_handshake(ssl : LibSSL::SSL) : LibC::Int
        fun is_init_finished = SSL_is_init_finished(ssl : LibSSL::SSL) : LibC::Int
        fun read_ex = SSL_read_ex(ssl : LibSSL::SSL, buffer : UInt8*, size : LibC::SizeT, read : LibC::SizeT*) : LibC::Int
        fun get_pending_cipher = SSL_get_pending_cipher(ssl : LibSSL::SSL) : LibSSL::SSLCipher
        fun cipher_get_protocol_id = SSL_CIPHER_get_protocol_id(cipher : LibSSL::SSLCipher) : UInt16
        fun set_ciphersuites = SSL_set_ciphersuites(ssl : LibSSL::SSL, list : UInt8*) : LibC::Int
        fun set_alpn_protos = SSL_set_alpn_protos(ssl : LibSSL::SSL, protos : UInt8*, size : LibC::UInt) : LibC::Int
        fun set1_host = SSL_set1_host(ssl : LibSSL::SSL, host : UInt8*) : LibC::Int
        fun err_clear_error = ERR_clear_error : Void
      end
    {% end %}

    # One side of a handshake. Nothing here touches a socket: `receive` takes
    # the CRYPTO data that arrived, and what TLS wants sent, the secrets it
    # derived and the peer's transport parameters are picked up afterwards.
    class Session
      # The AEADs QUIC version 1 defines keys for (CCM is left out).
      CIPHER_SUITES = "TLS_AES_128_GCM_SHA256:TLS_AES_256_GCM_SHA384:TLS_CHACHA20_POLY1305_SHA256"

      getter? server : Bool
      getter? handshake_complete : Bool = false
      # The peer's transport parameters, as it encoded them.
      getter peer_transport_parameters : Bytes?
      # The alert TLS wanted to send when the handshake failed.
      getter alert : UInt8?
      # CRYPTO data to send, with the level whose packets carry it.
      getter output : Deque({Level, Bytes}) = Deque({Level, Bytes}).new
      # Secrets not yet installed, in the order TLS derived them.
      getter secrets : Deque(Secret) = Deque(Secret).new

      {% if compare_versions(LibSSL::OPENSSL_VERSION, "3.5.0") >= 0 %}
        @ssl : LibSSL::SSL
        @dispatch : Lib::Dispatch[7]
        @transport_parameters : Bytes
        @input : StaticArray(Deque(Bytes), 4)
        @record : Bytes?
        @read_level = Level::Initial
        @write_level = Level::Initial
        @failure : String?

        # A server side handshake. *context* holds the certificate and the
        # ALPN protocol; *transport_parameters* is what this endpoint declares.
        def self.server(context : OpenSSL::SSL::Context::Server, transport_parameters : Bytes, cipher_suites : String = CIPHER_SUITES) : Session
          new(context, transport_parameters, true, cipher_suites)
        end

        # A client side handshake to *hostname*, offering *alpn*.
        def self.client(context : OpenSSL::SSL::Context::Client, transport_parameters : Bytes, hostname : String, alpn : String?,
                        cipher_suites : String = CIPHER_SUITES) : Session
          session = new(context, transport_parameters, false, cipher_suites)
          session.offer(hostname, alpn)
          session
        end

        protected def initialize(@context : OpenSSL::SSL::Context, transport_parameters : Bytes, @server : Bool, cipher_suites : String)
          @transport_parameters = transport_parameters.dup
          @input = StaticArray(Deque(Bytes), 4).new { Deque(Bytes).new }
          @dispatch = uninitialized Lib::Dispatch[7]
          @ssl = LibSSL.ssl_new(@context)
          raise OpenSSL::Error.new("SSL_new") unless @ssl

          callbacks = {
            {Lib::FUNC_CRYPTO_SEND, CRYPTO_SEND.pointer},
            {Lib::FUNC_CRYPTO_RECV_RCD, CRYPTO_RECV.pointer},
            {Lib::FUNC_CRYPTO_RELEASE_RCD, CRYPTO_RELEASE.pointer},
            {Lib::FUNC_YIELD_SECRET, YIELD_SECRET.pointer},
            {Lib::FUNC_GOT_TRANSPORT_PARAMS, GOT_TRANSPORT_PARAMS.pointer},
            {Lib::FUNC_ALERT, ALERT.pointer},
            {0, Pointer(Void).null},
          }
          callbacks.each_with_index do |(id, function), i|
            @dispatch[i] = Lib::Dispatch.new(function_id: id, function: function)
          end

          check Lib.set_quic_tls_cbs(@ssl, @dispatch.to_unsafe, self.as(Void*)), "SSL_set_quic_tls_cbs"
          check Lib.set_ciphersuites(@ssl, cipher_suites), "SSL_set_ciphersuites"
          check Lib.set_quic_tls_transport_params(@ssl, @transport_parameters, @transport_parameters.size), "SSL_set_quic_tls_transport_params"
          server ? Lib.set_accept_state(@ssl) : Lib.set_connect_state(@ssl)
        end

        protected def offer(hostname : String, alpn : String?) : Nil
          if alpn
            raise ArgumentError.new("ALPN protocol of #{alpn.bytesize} bytes") unless 1 <= alpn.bytesize <= 255
            @alpn = protos = Bytes.new(alpn.bytesize + 1)
            protos[0] = alpn.bytesize.to_u8
            alpn.to_slice.copy_to(protos + 1)
            # SSL_set_alpn_protos answers 0 when it worked
            raise OpenSSL::Error.new("SSL_set_alpn_protos") unless Lib.set_alpn_protos(@ssl, protos, protos.size) == 0
          end
          # SSL_set_tlsext_host_name
          check LibSSL.ssl_ctrl(@ssl, 55, 0, hostname.to_unsafe.as(Void*)).to_i32, "SSL_set_tlsext_host_name"
          check Lib.set1_host(@ssl, hostname), "SSL_set1_host"
        end

        @alpn : Bytes?

        def finalize
          LibSSL.ssl_free(@ssl)
        end

        # Starts a client's handshake: its first message is in `output` after.
        def start : Nil
          advance
        end

        # Hands TLS the CRYPTO data that arrived, in order, at *level*, and
        # lets the handshake go as far as it can.
        #
        # Raises `TransportError` when the handshake fails: its code carries
        # the TLS alert.
        def receive(level : Level, data : Bytes) : Nil
          if level < @read_level
            # the keys of that level are no longer used to read; a peer that
            # still sends handshake data there breaks the protocol
            raise TransportError.protocol_violation("CRYPTO data at the #{level} level after it was left")
          end
          @input[level.value] << data.dup unless data.empty?
          advance
        end

        # The ALPN protocol both sides agreed on.
        def alpn_protocol : String?
          LibSSL.ssl_get0_alpn_selected(@ssl, out data, out size)
          String.new(data, size) if size > 0
        end

        private def advance : Nil
          if failure = @failure
            raise TransportError.crypto(@alert || INTERNAL_ERROR, failure)
          end

          Lib.err_clear_error
          if handshake_complete?
            # post-handshake messages (session tickets, on a client)
            buffer = uninitialized UInt8[1]
            result = Lib.read_ex(@ssl, buffer, 0, out _)
          else
            result = Lib.do_handshake(@ssl)
            if result == 1
              finish_handshake
              return
            end
          end

          return if result == 1
          error = LibSSL.ssl_get_error(@ssl, result)
          # more CRYPTO data is needed
          if error.want_read? || error.want_write?
            check_extensions unless handshake_complete?
            return
          end
          fail(handshake_error)
        end

        private def finish_handshake : Nil
          check_extensions
          @handshake_complete = true
        end

        # OpenSSL goes on without the two extensions QUIC requires (RFC 9001,
        # sections 8.1 and 8.2). A server has read them once it has its
        # handshake keys, a client once it has its application keys.
        private def check_extensions : Nil
          return unless @write_level >= (server? ? Level::Handshake : Level::Application) || Lib.is_init_finished(@ssl) == 1

          unless @peer_transport_parameters
            @alert = MISSING_EXTENSION
            fail("no QUIC transport parameters from the peer")
          end
          unless alpn_protocol
            @alert = NO_APPLICATION_PROTOCOL
            fail("no application protocol in common")
          end
        end

        private def handshake_error : String
          message = String.new(LibCrypto.err_error_string(LibCrypto.err_get_error, nil))
          Lib.err_clear_error
          message
        end

        private def fail(message : String) : NoReturn
          @failure = message
          raise TransportError.crypto(@alert || HANDSHAKE_FAILURE, message)
        end

        private def check(result : Int32, function : String) : Nil
          raise OpenSSL::Error.new(function) unless result == 1
        end

        # The callbacks run inside SSL_do_handshake, on C's side of the
        # stack: they must not raise.

        protected def crypto_send(data : Bytes) : Nil
          @output << {@write_level, data.dup}
        end

        protected def crypto_receive : Bytes
          queue = @input[@read_level.value]
          @record = record = queue.shift? || Bytes.empty
          record
        end

        protected def crypto_release : Nil
          @record = nil
        end

        protected def yield_secret(level : Level, write : Bool, secret : Bytes) : Bool
          cipher = Lib.get_pending_cipher(@ssl)
          cipher = LibSSL.ssl_get_current_cipher(@ssl) unless cipher
          return false unless cipher

          suite = case Lib.cipher_get_protocol_id(cipher)
                  when 0x1301 then Crypto::Suite::AES128GCM
                  when 0x1302 then Crypto::Suite::AES256GCM
                  when 0x1303 then Crypto::Suite::ChaCha20Poly1305
                  else             return false
                  end

          if write
            @write_level = level
          else
            # data left over at the level being left belongs to no message
            return false unless @input[@read_level.value].empty?
            @read_level = level
          end
          @secrets << Secret.new(level, write, suite, secret.dup)
          true
        end

        protected def got_transport_parameters(params : Bytes) : Nil
          @peer_transport_parameters = params.dup
        end

        protected def alert!(code : UInt8) : Nil
          @alert = code
        end

        private CRYPTO_SEND = ->(ssl : LibSSL::SSL, buffer : UInt8*, size : LibC::SizeT, consumed : LibC::SizeT*, arg : Void*) : LibC::Int {
          arg.as(Session).crypto_send(Bytes.new(buffer, size))
          consumed.value = size
          1
        }

        private CRYPTO_RECV = ->(ssl : LibSSL::SSL, buffer : UInt8**, size : LibC::SizeT*, arg : Void*) : LibC::Int {
          record = arg.as(Session).crypto_receive
          buffer.value = record.to_unsafe
          size.value = LibC::SizeT.new(record.size)
          1
        }

        private CRYPTO_RELEASE = ->(ssl : LibSSL::SSL, size : LibC::SizeT, arg : Void*) : LibC::Int {
          arg.as(Session).crypto_release
          1
        }

        private YIELD_SECRET = ->(ssl : LibSSL::SSL, level : UInt32, direction : LibC::Int, secret : UInt8*, size : LibC::SizeT, arg : Void*) : LibC::Int {
          level = Level.from_value?(level)
          return 0 unless level
          arg.as(Session).yield_secret(level, direction == 1, Bytes.new(secret, size)) ? 1 : 0
        }

        private GOT_TRANSPORT_PARAMS = ->(ssl : LibSSL::SSL, params : UInt8*, size : LibC::SizeT, arg : Void*) : LibC::Int {
          arg.as(Session).got_transport_parameters(Bytes.new(params, size))
          1
        }

        private ALERT = ->(ssl : LibSSL::SSL, code : UInt8, arg : Void*) : LibC::Int {
          arg.as(Session).alert!(code)
          1
        }
      {% else %}
        def self.server(context : OpenSSL::SSL::Context::Server, transport_parameters : Bytes, cipher_suites : String = CIPHER_SUITES) : Session
          raise UnsupportedError.new("QUIC needs OpenSSL 3.5 or newer: this program is built with #{LibSSL::OPENSSL_VERSION}")
        end

        def self.client(context : OpenSSL::SSL::Context::Client, transport_parameters : Bytes, hostname : String, alpn : String?,
                        cipher_suites : String = CIPHER_SUITES) : Session
          raise UnsupportedError.new("QUIC needs OpenSSL 3.5 or newer: this program is built with #{LibSSL::OPENSSL_VERSION}")
        end

        private def initialize
          @server = false
        end

        def start : Nil
        end

        def receive(level : Level, data : Bytes) : Nil
        end

        def alpn_protocol : String?
        end
      {% end %}
    end
  end
end
