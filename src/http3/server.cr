module HTTP3
  # An HTTP/3 server: requests reach *handler* as they do over HTTP/1, in
  # the standard library's `HTTP::Server::Context`.
  #
  # ```
  # server = HTTP3::Server.new(context) do |ctx|
  #   ctx.response.print "Hello over HTTP/3"
  # end
  # server.bind("0.0.0.0", 443)
  # server.listen
  # ```
  class Server
    getter config : Config

    @quic : QUIC::Server
    @sessions = Set(Session).new
    @mutex = Mutex.new
    @handler : HTTP::Handler | HTTP::Handler::HandlerProc

    # Whether this program is linked to an OpenSSL that can run QUIC's
    # handshake (3.5 or newer).
    def self.available? : Bool
      QUIC::TLS.available?
    end

    # *context* holds the certificate; its ALPN protocol is set to `h3`.
    # *secret* keys the address validation tokens and the stateless resets:
    # see `QUIC::Server`.
    #
    # Raises `QUIC::TLS::UnsupportedError` unless `Server.available?`.
    def initialize(context : OpenSSL::SSL::Context::Server, @handler : HTTP::Handler | HTTP::Handler::HandlerProc,
                   @config : Config = Config.new, secret : Bytes = Random::Secure.random_bytes(32))
      context.alpn_protocol = ALPN
      @quic = QUIC::Server.new(context, @config.quic, secret)
    end

    def self.new(context : OpenSSL::SSL::Context::Server, config : Config = Config.new,
                 secret : Bytes = Random::Secure.random_bytes(32), &handler : HTTP::Handler::HandlerProc) : Server
      new(context, handler, config, secret)
    end

    # The QUIC server underneath: Retry policy, connection limit.
    def quic : QUIC::Server
      @quic
    end

    # Binds a UDP socket. Returns the address bound.
    def bind(host : String, port : Int32) : Socket::IPAddress
      @quic.bind(host, port)
    end

    def connections : Int32
      @quic.connections
    end

    # Serves until `close`.
    def listen : Nil
      @quic.listen do |connection|
        session = Session.new(connection, @handler, @config)
        @mutex.synchronize { @sessions << session }
        begin
          session.run
        ensure
          @mutex.synchronize { @sessions.delete(session) }
        end
      end
    end

    # Tells every client to send no more requests, waits up to *timeout* for
    # the requests in flight, then closes the connections and the socket.
    def close(timeout : Time::Span = @config.drain_timeout) : Nil
      sessions = @mutex.synchronize { @sessions.to_a }
      done = Channel(Nil).new(sessions.size)
      sessions.each do |session|
        spawn do
          session.shutdown(timeout)
        ensure
          done.send(nil)
        end
      end
      sessions.size.times { done.receive }
      @quic.close(Code::NO_ERROR.value, timeout: 1.second)
    end
  end
end
