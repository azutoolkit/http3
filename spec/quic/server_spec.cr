require "../spec_helper"
require "log/spec"
require "../support/tls"
require "../support/relay"

private def with_server(retry = QUIC::Server::Retry::Never, config = QUIC::Config.new, secret = Random::Secure.random_bytes(32), &)
  server = QUIC::Server.new(TestTLS.server_context, config, secret)
  server.retry = retry
  address = server.bind("127.0.0.1", 0)
  spawn do
    server.listen do |connection|
      # echo every stream
      while stream = connection.accept
        spawn echo_back(stream)
      end
    end
  end
  begin
    yield server, address.port
  ensure
    server.close(timeout: 1.second)
  end
end

private def echo_back(stream : QUIC::Stream) : Nil
  IO.copy(stream, stream)
  stream.close
rescue QUIC::Error | IO::Error
end

private def connect(port : Int32, config = QUIC::Config.new) : QUIC::Client
  QUIC::Client.connect("127.0.0.1", port, TestTLS.client_context, "h3", config, hostname: "localhost")
end

private def echo(client : QUIC::Client, data : Bytes) : Bytes
  stream = client.connection.open_stream
  spawn do
    stream.write(data)
    stream.close_write
  end
  output = IO::Memory.new
  IO.copy(stream, output)
  output.to_slice
end

# A raw UDP exchange: what the server answers to *datagram*, if anything.
# Each call comes from another port, unless it is given a *socket*.
private def exchange(port : Int32, datagram : Bytes, wait = 300.milliseconds, socket : UDPSocket? = nil) : Bytes?
  from = socket || UDPSocket.new
  from.connect("127.0.0.1", port) unless socket
  from.read_timeout = wait
  from.send(datagram)
  buffer = Bytes.new(2048)
  size, _ = from.receive(buffer)
  buffer[0, size].dup
rescue IO::TimeoutError
  nil
ensure
  from.try(&.close) unless socket
end

private def with_socket(port : Int32, &)
  socket = UDPSocket.new
  socket.connect("127.0.0.1", port)
  begin
    yield socket
  ensure
    socket.close
  end
end

class QUIC::Server
  # How many IDs it finds connections by.
  def ids : Int32
    @mutex.synchronize { @entries.size }
  end
end

if QUIC::TLS.available?
  describe QUIC::Server do
    it "serves streams over UDP" do
      with_server do |_, port|
        client = connect(port)
        echo(client, "hello".to_slice).should eq("hello".to_slice)
        data = Random::Secure.random_bytes(700_000)
        echo(client, data).should eq(data)
        client.close
      end
    end

    it "serves several connections at once" do
      with_server do |server, port|
        done = Channel(Bool).new
        8.times do |i|
          spawn do
            client = connect(port)
            data = Random::Secure.random_bytes(50_000 + i)
            done.send(echo(client, data) == data)
            client.close
          rescue ex
            done.send(false)
          end
        end
        8.times { done.receive.should be_true }
        server.connections.should be <= 8
      end
    end

    it "forgets a connection once it is closed" do
      with_server do |server, port|
        client = connect(port)
        echo(client, "x".to_slice)
        server.connections.should eq(1)
        client.close
        deadline = Time.instant + 3.seconds
        while server.connections > 0 && Time.instant < deadline
          sleep 10.milliseconds
        end
        server.connections.should eq(0)
      end
    end

    it "validates the client's address with a Retry packet" do
      with_server(QUIC::Server::Retry::Always) do |server, port|
        client = connect(port)
        echo(client, "after retry".to_slice).should eq("after retry".to_slice)
        client.close
      end
    end

    it "keeps no state for a client that has not answered a Retry packet" do
      with_server(QUIC::Server::Retry::Always) do |server, port|
        initial = first_flight
        answer = exchange(port, initial).not_nil!
        (answer[0] & 0xf0).should eq(0xf0)
        answer.size.should be < initial.size
        server.connections.should eq(0)
      end
    end

    it "takes the token of a Retry packet from the address it was sent to" do
      with_server(QUIC::Server::Retry::Always) do |server, port|
        with_socket(port) do |socket|
          scid = QUIC::ConnectionID.random(8)
          retry_scid, token = retry_of(exchange(port, initial(scid: scid), socket: socket).not_nil!)
          exchange(port, initial(retry_scid, scid, token), 50.milliseconds, socket)
          server.connections.should eq(1)
        end
      end
    end

    it "refuses a token that comes from another address" do
      with_server(QUIC::Server::Retry::Always) do |server, port|
        scid = QUIC::ConnectionID.random(8)
        retry_scid, token = retry_of(exchange(port, initial(scid: scid)).not_nil!)
        answer = exchange(port, initial(retry_scid, scid, token)).not_nil!
        server.connections.should eq(0)
        # an Initial packet that closes the connection, not another Retry
        (answer[0] & 0xf0).should eq(0xc0)
      end
    end

    it "refuses a token that was altered" do
      with_server(QUIC::Server::Retry::Always) do |server, port|
        with_socket(port) do |socket|
          scid = QUIC::ConnectionID.random(8)
          retry_scid, token = retry_of(exchange(port, initial(scid: scid), socket: socket).not_nil!)
          token[token.size - 1] ^= 1_u8
          answer = exchange(port, initial(retry_scid, scid, token), socket: socket).not_nil!
          (answer[0] & 0xf0).should eq(0xc0)
          server.connections.should eq(0)
        end
      end
    end

    it "refuses a token used with another connection ID than the Retry packet gave" do
      with_server(QUIC::Server::Retry::Always) do |server, port|
        with_socket(port) do |socket|
          scid = QUIC::ConnectionID.random(8)
          _, token = retry_of(exchange(port, initial(scid: scid), socket: socket).not_nil!)
          answer = exchange(port, initial(QUIC::ConnectionID.random(8), scid, token), socket: socket).not_nil!
          (answer[0] & 0xf0).should eq(0xc0)
          server.connections.should eq(0)
        end
      end
    end

    it "refuses a token that is too old" do
      with_server(QUIC::Server::Retry::Always) do |server, port|
        server.token_lifetime = 100.milliseconds
        with_socket(port) do |socket|
          scid = QUIC::ConnectionID.random(8)
          retry_scid, token = retry_of(exchange(port, initial(scid: scid), socket: socket).not_nil!)
          sleep 300.milliseconds
          answer = exchange(port, initial(retry_scid, scid, token), socket: socket).not_nil!
          (answer[0] & 0xf0).should eq(0xc0)
          server.connections.should eq(0)
        end
      end
    end

    it "answers an unknown version with Version Negotiation" do
      with_server do |server, port|
        datagram = Bytes.new(1200)
        datagram[0] = 0xc0
        IO::ByteFormat::BigEndian.encode(0x1a2a3a4a_u32, datagram + 1)
        datagram[5] = 8
        datagram[6, 8].fill(0xaa_u8)
        datagram[14] = 4
        datagram[15, 4].fill(0xbb_u8)

        answer = exchange(port, datagram).not_nil!
        IO::ByteFormat::BigEndian.decode(UInt32, answer + 1).should eq(0)
        # the IDs come back swapped
        answer[5].should eq(4)
        answer[6, 4].should eq(Bytes.new(4, 0xbb_u8))
        answer[10].should eq(8)
        answer[11, 8].should eq(Bytes.new(8, 0xaa_u8))
        IO::ByteFormat::BigEndian.decode(UInt32, answer + 19).should eq(QUIC::VERSION_1)
        server.connections.should eq(0)
      end
    end

    it "does not answer a small datagram of an unknown version" do
      with_server do |_, port|
        datagram = Bytes.new(200)
        datagram[0] = 0xc0
        IO::ByteFormat::BigEndian.encode(0x1a2a3a4a_u32, datagram + 1)
        datagram[5] = 8
        exchange(port, datagram).should be_nil
      end
    end

    it "does not answer a small Initial packet" do
      with_server do |server, port|
        exchange(port, initial(size: 1199), 100.milliseconds).should be_nil
        server.connections.should eq(0)
        exchange(port, initial(size: 1200), 100.milliseconds).should_not be_nil
        server.connections.should eq(1)
      end
    end

    it "answers a packet of an unknown connection with a stateless reset" do
      secret = Random::Secure.random_bytes(32)
      with_server(secret: secret) do |_, port|
        packet = Random::Secure.random_bytes(100)
        packet[0] = 0x40_u8 | (packet[0] & 0x3f)
        answer = exchange(port, packet).not_nil!
        answer.size.should be < packet.size
        (answer[0] & 0xc0).should eq(0x40)

        # the same token for the same ID, whatever else the packet holds
        again = exchange(port, packet).not_nil!
        again[again.size - 16, 16].should eq(answer[answer.size - 16, 16])
        again[0, again.size - 16].should_not eq(answer[0, answer.size - 16])
      end
    end

    it "follows a client whose port changes" do
      with_server do |server, port|
        relay = LossyRelay.new(port)
        client = connect(relay.port)
        echo(client, "before".to_slice).should eq("before".to_slice)
        relay.rebind
        started = Time.instant
        data = Random.new(1).random_bytes(300_000)
        echo(client, data).should eq(data)
        (Time.instant - started).should be < 3.seconds
        server.connections.should eq(1)
      ensure
        client.try(&.close)
        relay.try(&.close)
      end
    end

    it "counts the handshakes in progress" do
      with_server do |server, port|
        with_socket(port, &.send(first_flight))
        client = connect(port)
        echo(client, "x".to_slice)
        server.connections.should eq(2)
        server.handshakes.should eq(1)
        client.close
      end
    end

    it "forgets every ID of a connection that is over, and no other" do
      with_server do |server, port|
        clients = Array.new(3) { connect(port) }
        clients.each { |client| echo(client, "x".to_slice) }
        ids = server.ids
        clients.first.close
        deadline = Time.instant + 3.seconds
        while server.connections > 2 && Time.instant < deadline
          sleep 5.milliseconds
        end
        server.ids.should eq(ids // 3 * 2)
        echo(clients.last, "still here".to_slice).should eq("still here".to_slice)
        clients.each(&.close)
      end
    end

    it "raises when its socket fails, and not when it is closed" do
      server = QUIC::Server.new(TestTLS.server_context)
      expect_raises(QUIC::Error) { server.listen { } }

      server.bind("127.0.0.1", 0)
      result = Channel(Exception?).new(1)
      spawn do
        server.listen { }
        result.send(nil)
      rescue ex
        result.send(ex)
      end
      Fiber.yield
      server.close
      result.receive.should be_nil
    end

    it "warns when the system gives the socket small buffers" do
      Log.capture("quic") do |logs|
        server = QUIC::Server.new(TestTLS.server_context)
        server.bind("127.0.0.1", 0)
        limit = File.read("/proc/sys/net/core/rmem_max").to_i rescue 0
        if limit > 0 && limit < QUIC::Server::SOCKET_BUFFER
          logs.check(:warn, /net\.core\.rmem_max/)
        else
          logs.empty
        end
        server.close
      end
    end

    it "sends a stateless reset one byte smaller than what came, 64 at most" do
      with_server do |_, port|
        {29, 30, 43, 64, 65, 200}.each do |size|
          packet = Random::Secure.random_bytes(size)
          packet[0] = 0x40_u8 | (packet[0] & 0x3f)
          exchange(port, packet).not_nil!.size.should eq(Math.min(size - 1, 64))
        end
      end
    end

    it "does not answer a packet too small for a stateless reset to be smaller" do
      with_server do |_, port|
        packet = Random::Secure.random_bytes(28)
        packet[0] = 0x40_u8 | (packet[0] & 0x3f)
        exchange(port, packet).should be_nil
      end
    end

    it "limits the stateless answers per second" do
      with_server do |server, port|
        server.max_stateless_per_second = 3
        answers = 0
        10.times do
          packet = Random::Secure.random_bytes(100)
          packet[0] = 0x40_u8 | (packet[0] & 0x3f)
          answers += 1 if exchange(port, packet, 50.milliseconds)
        end
        answers.should be <= 6 # two seconds at most
        answers.should be >= 1
      end
    end

    it "tells a client whose server restarted, with a stateless reset" do
      secret = Random::Secure.random_bytes(32)
      config = QUIC::Config.new
      first = QUIC::Server.new(TestTLS.server_context, config, secret)
      port = first.bind("127.0.0.1", 0).port
      spawn { first.listen { |connection| connection.accept? } }

      client = connect(port)
      # the server goes away without a word, and comes back
      first.@socket.not_nil!.close
      second = QUIC::Server.new(TestTLS.server_context, config, secret)
      second.bind("127.0.0.1", port)
      spawn { second.listen { } }

      stream = client.connection.open_stream
      stream.write("anyone?".to_slice)
      deadline = Time.instant + 5.seconds
      until client.connection.closed? || Time.instant > deadline
        sleep 10.milliseconds
      end
      client.connection.close_error.try(&.message).should eq("stateless reset")
      second.close(timeout: 0.seconds)
    end

    it "refuses connections beyond its limit" do
      with_server do |server, port|
        server.max_connections = 1
        first = connect(port)
        expect_raises(QUIC::ConnectionClosed) { connect(port) }
        first.close
      end
    end

    it "closes its connections when it stops" do
      server = QUIC::Server.new(TestTLS.server_context)
      port = server.bind("127.0.0.1", 0).port
      spawn { server.listen { |connection| connection.accept? } }
      client = connect(port)
      # before that the server may only say "the application closed"
      until client.connection.handshake_confirmed?
        sleep 5.milliseconds
      end
      server.close(0x100_u64, "bye", timeout: 2.seconds)
      deadline = Time.instant + 3.seconds
      until !client.connection.open? || Time.instant > deadline
        sleep 10.milliseconds
      end
      error = client.connection.close_error.not_nil!
      error.code.should eq(0x100)
      error.remote?.should be_true
      server.connections.should eq(0)
    end

    it "survives random datagrams" do
      with_server do |server, port|
        socket = UDPSocket.new
        socket.connect("127.0.0.1", port)
        3000.times do |i|
          datagram = Random::Secure.random_bytes(i.even? ? 1200 : Random.rand(1..1300))
          datagram[0] |= 0xc0 if i % 3 == 0
          IO::ByteFormat::BigEndian.encode(QUIC::VERSION_1, datagram + 1) if i % 3 == 0 && datagram.size > 5
          socket.send(datagram)
          Fiber.yield if i % 50 == 0
        end
        socket.close
        client = connect(port)
        echo(client, "still here".to_slice).should eq("still here".to_slice)
        client.close
      end
    end
  end
end

# The first datagram of a client.
private def first_flight : Bytes
  client = QUIC::Connection.client(QUIC::Config.new, TestTLS.client_context, "localhost", "h3", Time.instant)
  client.transmit(Time.instant).not_nil!
end

# A well-formed Initial packet that holds a PING frame, in a datagram of
# *size* bytes.
private def initial(dcid = QUIC::ConnectionID.random(8), scid = QUIC::ConnectionID.random(8), token = Bytes.empty, size = 1200) : Bytes
  keys = QUIC::Crypto.initial_keys(dcid).client
  io = IO::Memory.new
  QUIC::Packet.write_long(io, QUIC::Packet::Type::Initial, dcid, scid, 1, token)
  payload = Bytes.new(size - io.pos - 2 - 1 - QUIC::Crypto::TAG_SIZE)
  payload[0] = 0x01_u8
  QUIC::VarInt.write(io, 1 + payload.size + QUIC::Crypto::TAG_SIZE, size: 2)
  QUIC::Packet.write_number(io, 0_u64, 1)
  QUIC::Packet.protect(keys, io.to_slice, 0_u64, 1, payload)
end

# The connection ID and the token of a Retry packet.
private def retry_of(packet : Bytes) : {QUIC::ConnectionID, Bytes}
  (packet[0] & 0xf0).should eq(0xf0)
  dcid_size = packet[5].to_i
  scid_size = packet[6 + dcid_size].to_i
  scid = QUIC::ConnectionID.new(packet[7 + dcid_size, scid_size])
  start = 7 + dcid_size + scid_size
  {scid, packet[start, packet.size - start - 16]}
end
