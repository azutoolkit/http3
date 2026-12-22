require "socket"
require "openssl/hmac"

module QUIC
  # Runs a connection over a socket: sends what it has to send, sleeps until
  # its next timer or until something happens. One fiber per connection.
  # :nodoc:
  module Endpoint
    # Datagrams sent in a row before other fibers get a turn.
    BURST = 32

    def self.wake(channel : Channel(Nil)) : Nil
      select
      when channel.send(nil)
      else
      end
    end

    # *send* may hold datagrams back until *flush* is called.
    def self.drive(connection : Connection, wake : Channel(Nil), established : Proc(Nil)? = nil, flush : Proc(Nil)? = nil, &send : Bytes ->) : Nil
      announced = false
      loop do
        now = Time.instant
        sent = 0
        while datagram = connection.transmit(now)
          send.call(datagram)
          sent += 1
          if sent % BURST == 0
            flush.try(&.call)
            Fiber.yield
            now = Time.instant
          end
        end

        flush.try(&.call)

        if !announced && connection.handshake_complete? && connection.open?
          announced = true
          established.try(&.call)
        end
        break if connection.closed?

        deadline = connection.timeout(now)
        unless deadline
          wake.receive
          next
        end

        span = deadline - Time.instant
        if span <= Time::Span.zero
          connection.handle_timeout(Time.instant)
          next
        end
        select
        when wake.receive
        when timeout(span)
          connection.handle_timeout(Time.instant)
        end
      end
    end
  end

  # A client connection over UDP. For tests and tools: the server is what
  # this library is for.
  class Client
    getter connection : Connection
    getter socket : UDPSocket

    def self.connect(host : String, port : Int32, context : OpenSSL::SSL::Context::Client, alpn : String,
                     config : Config = Config.new, hostname : String = host) : Client
      client = new(host, port, context, alpn, config, hostname)
      unless client.connection.wait_handshake
        error = client.connection.close_error
        client.close
        raise error || ConnectionClosed.new(0_u64, false, false, "handshake timeout")
      end
      client
    end

    def initialize(host : String, port : Int32, context : OpenSSL::SSL::Context::Client, alpn : String,
                   config : Config = Config.new, hostname : String = host)
      @socket = UDPSocket.new
      @socket.connect(host, port)
      @wake = Channel(Nil).new(1)
      @connection = Connection.client(config, context, hostname, alpn, Time.instant)
      wake = @wake
      @connection.on_wake = -> { Endpoint.wake(wake) }
      spawn(name: "quic-client-receive") { receive }
      spawn(name: "quic-client-drive") { drive }
    end

    def close(code : UInt64 = 0_u64, reason : String = "") : Nil
      @connection.close(code, reason)
    end

    private def receive : Nil
      buffer = Bytes.new(Connection::MAX_UDP_PAYLOAD_SIZE + 512)
      until @connection.closed?
        size, _ = @socket.receive(buffer)
        @connection.receive(buffer[0, size], Time.instant)
        Endpoint.wake(@wake)
      end
    rescue IO::Error
    end

    private def drive : Nil
      socket = @socket
      Endpoint.drive(@connection, @wake) do |datagram|
        begin
          socket.send(datagram)
        rescue IO::Error
        end
      end
    ensure
      @socket.close
    end
  end
end
