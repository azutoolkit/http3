require "../spec_helper"
require "../support/tls"

private alias Level = QUIC::TLS::Level

# Carries CRYPTO data between the two sessions until neither has any to send.
private def exchange(client : QUIC::TLS::Session, server : QUIC::TLS::Session) : Nil
  100.times do
    return if client.output.empty? && server.output.empty?
    while message = client.output.shift?
      server.receive(*message)
    end
    while message = server.output.shift?
      client.receive(*message)
    end
  end
  raise "the handshake does not end"
end

private def sessions(server_context = TestTLS.server_context, client_context = TestTLS.client_context, alpn = "h3", hostname = "localhost")
  server = QUIC::TLS::Session.server(server_context, "server-params".to_slice)
  client = QUIC::TLS::Session.client(client_context, "client-params".to_slice, hostname, alpn)
  {client, server}
end

private def secret(session, level, write)
  session.secrets.find { |secret| secret.level == level && secret.write? == write }.not_nil!
end

if QUIC::TLS.available?
  describe QUIC::TLS::Session do
    it "completes a handshake" do
      client, server = sessions
      client.start
      client.output.size.should eq(1)
      client.output.first[0].should eq(Level::Initial)
      client.handshake_complete?.should be_false

      exchange(client, server)

      client.handshake_complete?.should be_true
      server.handshake_complete?.should be_true
      client.alpn_protocol.should eq("h3")
      server.alpn_protocol.should eq("h3")
    end

    it "exchanges the transport parameters" do
      client, server = sessions
      client.start
      exchange(client, server)
      String.new(server.peer_transport_parameters.not_nil!).should eq("client-params")
      String.new(client.peer_transport_parameters.not_nil!).should eq("server-params")
    end

    it "gives both sides the same secrets, one side's write being the other's read" do
      client, server = sessions
      client.start
      exchange(client, server)

      {Level::Handshake, Level::Application}.each do |level|
        secret(client, level, true).secret.should eq(secret(server, level, false).secret)
        secret(server, level, true).secret.should eq(secret(client, level, false).secret)
        secret(client, level, true).secret.should_not eq(secret(client, level, false).secret)
        secret(client, level, true).suite.should eq(secret(server, level, false).suite)
      end
      client.secrets.size.should eq(4)
      server.secrets.size.should eq(4)
    end

    it "sends each flight at its level" do
      client, server = sessions
      client.start
      server.receive(*client.output.shift)

      levels = server.output.map(&.[0])
      levels.first.should eq(Level::Initial)  # ServerHello
      levels.should contain(Level::Handshake) # EncryptedExtensions to Finished
      levels.should_not contain(Level::Application)
      # a server may write at the application level, but reads it only once
      # it has the client's Finished
      server.secrets.any? { |s| s.level.application? && !s.write? }.should be_false
      server.handshake_complete?.should be_false
    end

    it "takes a ClientHello that arrives in pieces" do
      client, server = sessions
      client.start
      level, hello = client.output.shift
      hello.each_slice(7) { |piece| server.receive(level, Slice.new(piece.size) { |i| piece[i] }) }
      exchange(client, server)
      server.handshake_complete?.should be_true
    end

    it "negotiates each of the three AEADs" do
      {"TLS_AES_128_GCM_SHA256" => QUIC::Crypto::Suite::AES128GCM, "TLS_AES_256_GCM_SHA384" => QUIC::Crypto::Suite::AES256GCM,
       "TLS_CHACHA20_POLY1305_SHA256" => QUIC::Crypto::Suite::ChaCha20Poly1305}.each do |name, suite|
        server = QUIC::TLS::Session.server(TestTLS.server_context, "server-params".to_slice, cipher_suites: name)
        client, _ = sessions
        client.start
        exchange(client, server)
        server.handshake_complete?.should be_true
        secret(server, Level::Application, true).suite.should eq(suite)
        secret(server, Level::Application, true).keys.key.size.should eq(suite.key_size)
      end
    end

    it "fails when there is no application protocol in common, before the server answers" do
      client, server = sessions(alpn: "hq-interop")
      client.start
      error = expect_raises(QUIC::TransportError) { server.receive(*client.output.shift) }
      error.code.should eq(QUIC::TransportError::CRYPTO_ERROR + QUIC::TLS::NO_APPLICATION_PROTOCOL)
      server.handshake_complete?.should be_false
    end

    it "fails when the client offers no application protocol" do
      client, server = sessions(alpn: nil)
      client.start
      error = expect_raises(QUIC::TransportError) { exchange(client, server) }
      error.code.should eq(QUIC::TransportError::CRYPTO_ERROR + QUIC::TLS::NO_APPLICATION_PROTOCOL)
      server.handshake_complete?.should be_false
    end

    it "fails on the hello of a client that is not a QUIC client" do
      server = QUIC::TLS::Session.server(TestTLS.server_context, "server-params".to_slice)
      # an ordinary TLS client sends no transport parameters
      error = expect_raises(QUIC::TransportError) { server.receive(Level::Initial, plain_client_hello) }
      error.code.should eq(QUIC::TransportError::CRYPTO_ERROR + 109) # missing_extension
      server.handshake_complete?.should be_false
    end

    it "fails on the client when the certificate is not trusted" do
      client, server = sessions(client_context: TestTLS.client_context(trust: false))
      client.start
      error = expect_raises(QUIC::TransportError) { exchange(client, server) }
      error.code.should eq(QUIC::TransportError::CRYPTO_ERROR + 48) # unknown_ca
      client.handshake_complete?.should be_false
    end

    it "fails on the client when the certificate is for another name" do
      client, server = sessions(hostname: "example.com")
      client.start
      expect_raises(QUIC::TransportError) { exchange(client, server) }
      client.handshake_complete?.should be_false
    end

    it "fails on bytes that are not a handshake message" do
      server = QUIC::TLS::Session.server(TestTLS.server_context, "server-params".to_slice)
      error = expect_raises(QUIC::TransportError) { server.receive(Level::Initial, Bytes.new(64, 0xff_u8)) }
      error.code.should be >= QUIC::TransportError::CRYPTO_ERROR
      # and keeps failing
      expect_raises(QUIC::TransportError) { server.receive(Level::Initial, Bytes.new(4)) }
    end

    it "fails on a ClientHello that was altered" do
      client, server = sessions
      client.start
      level, hello = client.output.shift
      hello[1] = 0xff # a length the message does not have
      hello[2] = 0xff
      hello[3] = 0xff
      expect_raises(QUIC::TransportError) { server.receive(level, hello) }
    end

    it "refuses CRYPTO data at a level the handshake left" do
      client, server = sessions
      client.start
      exchange(client, server)
      error = expect_raises(QUIC::TransportError) { server.receive(Level::Initial, Bytes.new(4)) }
      error.code.should eq(QUIC::TransportError::Code::PROTOCOL_VIOLATION.value)
    end

    it "survives random input at every step" do
      random = Random.new(5)
      200.times do
        client, server = sessions
        client.start
        begin
          level, hello = client.output.shift
          hello[random.rand(hello.size)] ^= random.rand(1..255).to_u8 if random.next_bool
          server.receive(level, hello)
          while message = server.output.shift?
            data = message[1]
            data[random.rand(data.size)] ^= random.rand(1..255).to_u8 if random.rand(3) == 0
            client.receive(message[0], data)
          end
          exchange(client, server)
        rescue QUIC::TransportError
        end
      end
    end
  end
else
  describe QUIC::TLS::Session do
    it "says that OpenSSL is too old" do
      expect_raises(QUIC::TLS::UnsupportedError, /OpenSSL 3.5/) do
        QUIC::TLS::Session.server(TestTLS.server_context, Bytes.empty)
      end
    end
  end
end

# The ClientHello of an ordinary TLS 1.3 client, taken from a memory BIO pair.
private def plain_client_hello : Bytes
  reader, writer = IO.pipe
  spawn do
    OpenSSL::SSL::Socket::Client.new(IO::Stapled.new(IO::Memory.new, writer), TestTLS.client_context, hostname: "localhost")
  rescue
  ensure
    writer.close
  end
  record = Bytes.new(5)
  reader.read_fully(record)
  body = Bytes.new((record[3].to_i << 8) | record[4])
  reader.read_fully(body)
  body
end
