require "../spec_helper"
require "../support/pair"

if QUIC::TLS.available?
  describe QUIC::Connection do
    describe "handshake" do
      it "completes" do
        pair = Pair.new
        pair.run_until { pair.client.handshake_confirmed? && pair.server.handshake_confirmed? }

        pair.client.state.should eq(QUIC::Connection::State::Established)
        pair.server.state.should eq(QUIC::Connection::State::Established)
        pair.client.alpn_protocol.should eq("h3")
        pair.server.address_validated?.should be_true
        pair.client.peer_parameters.not_nil!.initial_max_streams_bidi.should eq(100)
      end

      it "takes few datagrams and no time on a clean link" do
        pair = Pair.new
        start = pair.now
        pair.flush
        pair.client.handshake_confirmed?.should be_true
        pair.now.should eq(start)
        pair.client_sent.should be <= 4
        pair.server_sent.should be <= 5
      end

      it "pads the client's first datagram to 1200 bytes" do
        pair = Pair.new
        pair.client.transmit(pair.now).not_nil!.size.should eq(1200)
      end

      it "goes quiet once done" do
        pair = Pair.connected
        pair.pass(1.second) # the last acknowledgements
        sent = {pair.client_sent, pair.server_sent}
        pair.pass(5.seconds)
        {pair.client_sent, pair.server_sent}.should eq(sent)
      end
    end

    describe "streams" do
      it "carries a request and its response" do
        pair = Pair.connected
        request = pair.client.open_stream
        request.id.should eq(0)
        request.write("hello".to_slice)
        request.close_write
        pair.flush

        stream = pair.server.accept?.not_nil!
        stream.id.should eq(0)
        String.new(read_all(stream)).should eq("hello")
        stream.read_available(Bytes.new(10)).should eq(0)

        stream.write("world".to_slice)
        stream.close_write
        pair.flush
        String.new(read_all(request)).should eq("world")
        request.read_available(Bytes.new(10)).should eq(0)
      end

      it "numbers streams by who opened them and their kind" do
        pair = Pair.connected
        pair.client.open_stream.id.should eq(0)
        pair.client.open_stream.id.should eq(4)
        pair.client.open_stream(bidirectional: false).id.should eq(2)
        pair.server.open_stream.id.should eq(1)
        pair.server.open_stream(bidirectional: false).id.should eq(3)
        pair.server.open_stream(bidirectional: false).id.should eq(7)
      end

      it "carries megabytes both ways through the flow control windows" do
        pair = Pair.connected
        start = pair.now
        upload = Random.new(1).random_bytes(3_000_000)
        download = Random.new(2).random_bytes(2_000_000)

        up = pair.client.open_stream
        received_up = IO::Memory.new
        received_down = IO::Memory.new
        up_offset = 0
        down_offset = 0
        peer = nil

        pair.run_until do
          up_offset += up.write_available(upload + up_offset) if up_offset < upload.size
          up.close_write if up_offset == upload.size && !up.closed?

          peer ||= pair.server.accept?
          if stream = peer
            received_up.write(read_all(stream))
            down_offset += stream.write_available(download + down_offset) if down_offset < download.size
            stream.close_write if down_offset == download.size && !stream.closed?
          end
          received_down.write(read_all(up))
          received_up.pos == upload.size && received_down.pos == download.size
        end

        received_up.to_slice.should eq(upload)
        received_down.to_slice.should eq(download)
        (pair.now - start).should be < 1.second # only acknowledgement delays
      end
    end

    describe "on a bad link" do
      {0.05, 0.2}.each do |rate|
        it "delivers everything with #{(rate * 100).to_i}% of the datagrams lost" do
          random = Random.new(42)
          pair = Pair.new
          pair.filter = ->(datagram : Bytes, to_server : Bool) { random.rand < rate ? [] of Bytes : [datagram] }
          pair.run_until { pair.client.handshake_confirmed? && pair.server.handshake_confirmed? }

          data = Random.new(3).random_bytes(400_000)
          stream = pair.client.open_stream
          stream.write_available(data[0, 1])
          peer = nil
          pair.run_until { !(peer = pair.server.accept?).nil? }
          (transfer(pair, stream, peer.not_nil!, data + 1) == data).should be_true
          pair.client.open?.should be_true
          pair.server.open?.should be_true
        end
      end

      it "delivers the same bytes both ways under loss, reordering and duplication" do
        random = Random.new(7)
        held = [] of Bytes
        pair = Pair.new
        pair.filter = ->(datagram : Bytes, to_server : Bool) do
          case random.rand(10)
          when 0 then [] of Bytes
          when 1 then [datagram, datagram]
          when 2
            held << datagram
            [] of Bytes
          else
            out = [datagram]
            out.concat(held)
            held.clear
            out
          end
        end
        pair.run_until { pair.client.handshake_confirmed? && pair.server.handshake_confirmed? }

        up = Random.new(4).random_bytes(300_000)
        down = Random.new(5).random_bytes(300_000)
        stream = pair.client.open_stream
        stream.write_available(up[0, 1])
        peer = nil
        pair.run_until { !(peer = pair.server.accept?).nil? }
        (transfer(pair, stream, peer.not_nil!, up + 1) == up).should be_true
        (transfer(pair, peer.not_nil!, stream, down) == down).should be_true
      end

      it "completes the handshake when the first flights are lost" do
        dropped = 0
        pair = Pair.new
        pair.filter = ->(datagram : Bytes, to_server : Bool) do
          if dropped < 4
            dropped += 1
            [] of Bytes
          else
            [datagram]
          end
        end
        start = pair.now
        pair.run_until { pair.client.handshake_confirmed? && pair.server.handshake_confirmed? }
        (pair.now - start).should be < 10.seconds
      end

      it "survives datagrams altered in flight" do
        random = Random.new(11)
        30.times do
          pair = Pair.new
          pair.filter = ->(datagram : Bytes, to_server : Bool) do
            if random.rand(5) == 0
              copy = datagram.dup
              copy[random.rand(copy.size)] ^= (1_u8 << random.rand(8))
              [copy]
            else
              [datagram]
            end
          end
          data = random.random_bytes(50_000)
          begin
            # without a round trip time the client probes every millisecond: that takes many rounds
            pair.run_until(20_000) { pair.client.handshake_confirmed? && pair.server.handshake_confirmed? || !pair.client.open? }
            next unless pair.client.open? && pair.server.open?
            stream = pair.client.open_stream
            stream.write_available(data[0, 1])
            peer = nil
            pair.run_until(2000) { !(peer = pair.server.accept?).nil? || !pair.client.open? || !pair.server.open? }
            next unless peer
            # altered packets fail authentication and are sent again: the data arrives intact
            (transfer(pair, stream, peer.not_nil!, data + 1) == data).should be_true
          rescue QUIC::ConnectionClosed
            # an altered handshake message may end the connection: that is allowed
          end
        end
      end

      it "never raises on random datagrams" do
        random = Random.new(13)
        pair = Pair.connected
        5000.times do
          pair.server.receive(random.random_bytes(random.rand(1..1300)), pair.now)
          pair.client.receive(random.random_bytes(random.rand(1..1300)), pair.now)
        end
        pair.flush
        pair.server.open?.should be_true
        pair.client.open?.should be_true
      end
    end

    describe "flow control" do
      it "stops at the stream window when the peer does not read" do
        config = QUIC::Config.new
        config.max_stream_data = 10_000_u64
        pair = Pair.connected(config)
        stream = pair.client.open_stream
        stream.write_available(Bytes.new(50_000)).should eq(50_000)
        pair.pass(2.seconds)

        peer = pair.server.accept?.not_nil!
        peer.recv.not_nil!.highest.should eq(10_000)
        pair.client.blocked_streams.should eq(1)

        # reading opens the window
        read_all(peer).size.should eq(10_000)
        pair.pass(1.second)
        peer.recv.not_nil!.highest.should eq(20_000)
      end

      it "stops at the connection window across streams" do
        config = QUIC::Config.new
        config.max_data = 30_000_u64
        config.max_stream_data = 20_000_u64
        pair = Pair.connected(config)
        streams = Array.new(3) { pair.client.open_stream }
        streams.each(&.write_available(Bytes.new(20_000)))
        pair.pass(2.seconds)

        peers = Array.new(3) { pair.server.accept?.not_nil! }
        peers.sum(&.recv.not_nil!.highest).should eq(30_000)

        peers.each { |peer| read_all(peer) }
        pair.pass(2.seconds)
        peers.each { |peer| read_all(peer) }
        pair.pass(2.seconds)
        peers.sum(&.recv.not_nil!.highest).should eq(60_000)
      end

      it "closes the connection on a peer that sends beyond the stream window" do
        pair = Pair.connected
        pair.server.open_stream # stream 1
        pair.flush
        pair.server.inject(QUIC::Frame::Stream.new(1_u64, 300_000_u64, "x".to_slice))
        pair.flush
        error = pair.client.close_error.not_nil!
        error.code.should eq(QUIC::TransportError::Code::FLOW_CONTROL_ERROR.value)
        error.remote?.should be_false
        pair.server.close_error.not_nil!.remote?.should be_true
        pair.server.close_error.not_nil!.code.should eq(QUIC::TransportError::Code::FLOW_CONTROL_ERROR.value)
      end

      it "closes the connection on a peer that sends beyond the connection window" do
        config = QUIC::Config.new
        config.max_data = 1000_u64
        pair = Pair.connected(QUIC::Config.new, config)
        # the client allows 1000 bytes in all, 262144 per stream
        3.times do |i|
          pair.server.open_stream
          pair.server.inject(QUIC::Frame::Stream.new((i * 4 + 1).to_u64, 0_u64, Bytes.new(400)))
        end
        pair.flush
        pair.client.close_error.not_nil!.code.should eq(QUIC::TransportError::Code::FLOW_CONTROL_ERROR.value)
      end

      it "holds a write once the send buffer is full" do
        config = QUIC::Config.new
        config.send_buffer_size = 5000
        config.max_stream_data = 1000_u64
        pair = Pair.connected(config)
        stream = pair.client.open_stream
        stream.write_available(Bytes.new(8000)).should eq(5000)
        stream.write_available(Bytes.new(8000)).should eq(0)
        pair.pass(1.second)
        stream.write_available(Bytes.new(8000)).should eq(1000) # what was acknowledged
      end
    end

    describe "stream limits" do
      it "refuses to open more streams than the peer allows" do
        config = QUIC::Config.new
        config.max_streams_bidi = 2_u64
        config.max_streams_uni = 1_u64
        pair = Pair.connected(config)
        2.times { pair.client.open_stream }
        expect_raises(QUIC::StreamLimitError) { pair.client.open_stream }
        pair.client.open_stream(bidirectional: false)
        expect_raises(QUIC::StreamLimitError) { pair.client.open_stream(bidirectional: false) }
      end

      it "allows another stream once one is finished on both sides" do
        config = QUIC::Config.new
        config.max_streams_bidi = 1_u64
        pair = Pair.connected(config)

        5.times do |i|
          stream = pair.client.open_stream
          stream.id.should eq(i * 4)
          stream.write("ping".to_slice)
          stream.close_write
          pair.flush
          peer = pair.server.accept?.not_nil!
          String.new(read_all(peer)).should eq("ping")
          peer.write("pong".to_slice)
          peer.close_write
          pair.pass(1.second)
          String.new(read_all(stream)).should eq("pong")
          pair.pass(1.second)
        end
        pair.server.open_streams.should eq(0)
        pair.client.open_streams.should eq(0)
      end

      it "closes the connection on a peer that opens a stream beyond the limit" do
        config = QUIC::Config.new
        config.max_streams_bidi = 2_u64
        pair = Pair.connected(config)
        pair.client.inject(QUIC::Frame::Stream.new(8_u64, 0_u64, "x".to_slice))
        pair.flush
        pair.server.close_error.not_nil!.code.should eq(QUIC::TransportError::Code::STREAM_LIMIT_ERROR.value)
      end

      it "does not give credit for streams nobody accepted" do
        config = QUIC::Config.new
        config.max_streams_uni = 3_u64
        pair = Pair.connected(config)
        3.times do
          stream = pair.client.open_stream(bidirectional: false)
          stream.write("x".to_slice)
          stream.close_write
        end
        pair.pass(1.second)
        expect_raises(QUIC::StreamLimitError) { pair.client.open_stream(bidirectional: false) }

        pair.server.accept?.should_not be_nil
        pair.pass(1.second)
        pair.client.open_stream(bidirectional: false).id.should eq(14)
      end

      it "opens the streams below the one a frame names" do
        pair = Pair.connected
        pair.client.inject(QUIC::Frame::Stream.new(8_u64, 0_u64, "c".to_slice))
        # the client itself must know the streams, to take frames about them
        3.times { pair.client.open_stream }
        pair.flush
        pair.server.accept?.not_nil!.id.should eq(0)
        pair.server.accept?.not_nil!.id.should eq(4)
        third = pair.server.accept?.not_nil!
        third.id.should eq(8)
        String.new(read_all(third)).should eq("c")
        pair.server.accept?.should be_nil
      end
    end

    describe "stream errors" do
      it "tells the reader when the peer resets" do
        pair = Pair.connected
        stream = pair.client.open_stream
        stream.write("partial".to_slice)
        pair.flush
        peer = pair.server.accept?.not_nil!
        stream.reset(0x10c_u64)
        pair.flush
        error = expect_raises(QUIC::StreamError) { peer.read_available(Bytes.new(10)) }
        error.code.should eq(0x10c)
        expect_raises(IO::Error) { stream.write_available("more".to_slice) }
      end

      it "resets the stream when the peer stops reading" do
        pair = Pair.connected
        stream = pair.client.open_stream
        stream.write("request".to_slice)
        pair.flush
        peer = pair.server.accept?.not_nil!
        peer.stop_reading(0x100_u64)
        pair.flush
        error = expect_raises(QUIC::StreamError) { stream.write_available("more".to_slice) }
        error.code.should eq(0x100)
        # the other direction still works
        peer.write("response".to_slice)
        peer.close_write
        pair.flush
        String.new(read_all(stream)).should eq("response")
        pair.pass(1.second)
        pair.server.open_streams.should eq(0)
        pair.client.open_streams.should eq(0)
      end

      it "gives the connection window back for data nobody will read" do
        config = QUIC::Config.new
        config.max_data = 20_000_u64
        config.max_stream_data = 20_000_u64
        pair = Pair.connected(config)

        10.times do
          stream = pair.client.open_stream
          stream.write_available(Bytes.new(15_000))
          pair.pass(1.second)
          peer = pair.server.accept?.not_nil!
          peer.stop_reading(0_u64)
          peer.close_write
          pair.pass(1.second)
        end
        pair.server.open?.should be_true
        pair.server.open_streams.should eq(0)
      end

      it "refuses frames for the wrong side of a unidirectional stream" do
        pair = Pair.connected
        stream = pair.server.open_stream(bidirectional: false) # stream 3
        stream.write("x".to_slice)
        pair.flush
        pair.client.accept?
        pair.client.inject(QUIC::Frame::Stream.new(3_u64, 0_u64, "y".to_slice))
        pair.flush
        pair.server.close_error.not_nil!.code.should eq(QUIC::TransportError::Code::STREAM_STATE_ERROR.value)
      end

      it "refuses frames for a stream this endpoint would open but has not" do
        pair = Pair.connected
        pair.client.inject(QUIC::Frame::MaxStreamData.new(1_u64, 1000_u64))
        pair.flush
        pair.server.close_error.not_nil!.code.should eq(QUIC::TransportError::Code::STREAM_STATE_ERROR.value)
      end

      it "refuses a stream whose end moves" do
        pair = Pair.connected
        pair.client.open_stream
        pair.client.inject(QUIC::Frame::Stream.new(0_u64, 0_u64, "abc".to_slice, fin: true))
        pair.client.inject(QUIC::Frame::Stream.new(0_u64, 3_u64, "d".to_slice))
        pair.flush
        pair.server.close_error.not_nil!.code.should eq(QUIC::TransportError::Code::FINAL_SIZE_ERROR.value)
      end

      it "ignores frames for streams that are over" do
        pair = Pair.connected
        stream = pair.client.open_stream
        stream.write("x".to_slice)
        stream.close_write
        pair.flush
        peer = pair.server.accept?.not_nil!
        read_all(peer)
        peer.close_write
        pair.pass(1.second)
        read_all(stream)
        pair.pass(1.second)
        pair.server.open_streams.should eq(0)

        pair.client.inject(QUIC::Frame::Stream.new(0_u64, 0_u64, "x".to_slice, fin: true))
        pair.client.inject(QUIC::Frame::ResetStream.new(0_u64, 1_u64, 1_u64))
        pair.client.inject(QUIC::Frame::MaxStreamData.new(0_u64, 1_000_000_u64))
        pair.pass(1.second)
        pair.server.open?.should be_true
      end
    end

    describe "rules a peer must keep" do
      it "refuses HANDSHAKE_DONE from a client" do
        pair = Pair.connected
        pair.client.inject(QUIC::Frame::HandshakeDone.new)
        pair.flush
        pair.server.close_error.not_nil!.code.should eq(QUIC::TransportError::Code::PROTOCOL_VIOLATION.value)
      end

      it "refuses NEW_TOKEN from a client" do
        pair = Pair.connected
        pair.client.inject(QUIC::Frame::NewToken.new("t".to_slice))
        pair.flush
        pair.server.close_error.not_nil!.code.should eq(QUIC::TransportError::Code::PROTOCOL_VIOLATION.value)
      end

      it "refuses more connection IDs than it allows" do
        pair = Pair.connected
        pair.pass(1.second)
        3.times do |i|
          pair.client.inject(QUIC::Frame::NewConnectionID.new((10 + i).to_u64, 0_u64, QUIC::ConnectionID.random, Bytes.new(16)))
        end
        pair.flush
        pair.server.close_error.not_nil!.code.should eq(QUIC::TransportError::Code::CONNECTION_ID_LIMIT_ERROR.value)
      end

      it "refuses the retirement of a connection ID it did not issue" do
        pair = Pair.connected
        pair.client.inject(QUIC::Frame::RetireConnectionID.new(50_u64))
        pair.flush
        pair.server.close_error.not_nil!.code.should eq(QUIC::TransportError::Code::PROTOCOL_VIOLATION.value)
      end

      it "gives a new connection ID for one that is retired, a bounded number of times" do
        pair = Pair.connected
        pair.pass(1.second)
        pair.server.local_cids.size.should eq(2)
        issued = [] of QUIC::ConnectionID
        pair.server.on_connection_id = ->(cid : QUIC::ConnectionID, added : Bool) { issued << cid if added; nil }

        (1_u64..200_u64).each do |sequence|
          break unless pair.server.local_cids.has_key?(sequence)
          pair.client.retire(sequence)
          pair.pass(100.milliseconds)
        end
        pair.server.open?.should be_true
        issued.size.should be <= QUIC::Connection::MAX_ISSUED_CIDS
        pair.server.local_cids.size.should eq(1)
      end

      it "answers a path challenge, the latest of many only" do
        pair = Pair.connected
        pair.pass(1.second)
        before = pair.server_sent
        100.times { |i| pair.client.inject(QUIC::Frame::PathChallenge.new(Bytes.new(8, i.to_u8))) }
        pair.pass(1.second)
        (pair.server_sent - before).should be < 20
      end

      it "refuses an acknowledgement of a packet it never sent" do
        pair = Pair.connected
        pair.client.inject(QUIC::Frame::Ack.new([{0_u64, 1_000_000_u64}]))
        pair.flush
        pair.server.close_error.not_nil!.code.should eq(QUIC::TransportError::Code::PROTOCOL_VIOLATION.value)
      end
    end

    describe "closing" do
      it "tells the peer the application's code and reason" do
        pair = Pair.connected
        stream = pair.client.open_stream
        stream.write("x".to_slice)
        pair.flush
        peer = pair.server.accept?.not_nil!
        read_all(peer)

        pair.server.close(0x101_u64, "going away", now: pair.now)
        pair.server.state.should eq(QUIC::Connection::State::Closing)
        pair.flush

        error = pair.client.close_error.not_nil!
        error.code.should eq(0x101)
        error.application?.should be_true
        error.remote?.should be_true
        error.message.should eq("going away")
        pair.client.state.should eq(QUIC::Connection::State::Draining)

        expect_raises(QUIC::ConnectionClosed) { stream.write_available("y".to_slice) }
        expect_raises(QUIC::ConnectionClosed) { peer.read_available(Bytes.new(1)) }
        expect_raises(QUIC::ConnectionClosed) { pair.client.open_stream }
      end

      it "is over after three probe timeouts, and sends nothing after" do
        pair = Pair.connected
        pair.client.close(0_u64, now: pair.now)
        pair.flush
        pair.pass(5.seconds)
        pair.client.closed?.should be_true
        pair.server.closed?.should be_true
        pair.client.transmit(pair.now).should be_nil
        pair.client.timeout(pair.now).should be_nil
      end

      it "repeats the close to a peer that keeps sending, less and less often" do
        pair = Pair.connected
        pair.server.close(0_u64, now: pair.now)
        pair.server.transmit(pair.now).should_not be_nil # lost
        closes = 0
        64.times do
          pair.client.inject(QUIC::Frame::Ping.new)
          pair.server.receive(pair.client.transmit(pair.now).not_nil!, pair.now)
          closes += 1 if pair.server.transmit(pair.now)
        end
        closes.should eq(7) # after 1, 2, 4, 8, 16, 32 and 64 datagrams
      end

      it "closes silently after the idle timeout" do
        pair = Pair.connected
        pair.pass(1.second)
        sent = {pair.client_sent, pair.server_sent}
        pair.pass(31.seconds)
        pair.client.closed?.should be_true
        pair.server.closed?.should be_true
        {pair.client_sent, pair.server_sent}.should eq(sent)
        pair.client.close_error.not_nil!.message.should eq("idle timeout")
      end

      it "stays open while something waits for this endpoint, and the peer answers" do
        pair = Pair.connected
        pair.server.keep_alive = true
        pair.pass(2.minutes)
        pair.client.open?.should be_true
        pair.server.open?.should be_true
        pair.server.keep_alive = false
        pair.pass(61.seconds)
        pair.server.closed?.should be_true
      end

      it "closes all the same when the peer is gone" do
        pair = Pair.connected
        pair.server.keep_alive = true
        pair.filter = ->(_datagram : Bytes, _to_server : Bool) { [] of Bytes }
        pair.pass(61.seconds)
        pair.server.closed?.should be_true
      end

      it "uses the shorter of the two idle timeouts" do
        short = QUIC::Config.new
        short.max_idle_timeout = 5.seconds
        pair = Pair.connected(QUIC::Config.new, short)
        pair.pass(6.seconds)
        pair.server.closed?.should be_true
      end

      it "gives up on a handshake that does not finish in time" do
        pair = Pair.new
        pair.filter = ->(datagram : Bytes, to_server : Bool) { to_server ? [datagram] : [] of Bytes }
        pair.pass(11.seconds)
        pair.server.closed?.should be_true
        pair.client.closed?.should be_true
        pair.server.close_error.not_nil!.message.should eq("handshake timeout")
      end

      it "reports a failed handshake to the peer" do
        pair = Pair.new(alpn: "nope")
        pair.flush
        pair.server.close_error.not_nil!.code.should eq(QUIC::TransportError::CRYPTO_ERROR + 120)
        pair.client.close_error.not_nil!.code.should eq(QUIC::TransportError::CRYPTO_ERROR + 120)
        pair.client.close_error.not_nil!.remote?.should be_true
      end
    end

    describe "before the client's address is validated" do
      it "sends at most three times what it received" do
        pair = Pair.new
        received = 0
        # the server hears the client's first flight, then nothing
        pair.filter = ->(datagram : Bytes, to_server : Bool) do
          if to_server && pair.server_bytes > 1000
            [] of Bytes
          else
            received += datagram.size if to_server
            [datagram]
          end
        end
        pair.pass(9.seconds)
        pair.server.address_validated?.should be_false
        pair.server_bytes.should be <= 3 * received
        # it had more to say: the limit is what stopped it
        pair.server_bytes.should be > 3 * received - 1200
        pair.server.timeout(pair.now).should eq(pair.server.timeout(pair.now + 1.hour))
      end

      it "ignores an Initial packet in a datagram under 1200 bytes" do
        pair = Pair.new
        first = pair.client.transmit(pair.now).not_nil!
        header = QUIC::Packet.parse(first, 8)
        server = QUIC::Connection.server(QUIC::Config.new, TestTLS.server_context, pair.now,
          scid: QUIC::ConnectionID.random, dcid: header.scid, initial_dcid: header.dcid)

        # a well-formed Initial packet with a PING, in 300 bytes
        keys = QUIC::Crypto.initial_keys(header.dcid).client
        io = IO::Memory.new
        QUIC::Packet.write_long(io, QUIC::Packet::Type::Initial, header.dcid, header.scid, 4)
        payload = Bytes.new(250)
        payload[0] = 0x01
        QUIC::VarInt.write(io, 4 + payload.size + 16, size: 2)
        QUIC::Packet.write_number(io, 9_u64, 4)
        small = QUIC::Packet.protect(keys, io.to_slice, 9_u64, 4, payload)

        # with room to answer: the first flight arrived
        server.receive(first, pair.now)
        while server.transmit(pair.now)
        end

        server.receive(small.dup, pair.now)
        server.transmit(pair.now).should be_nil

        # the same packet in a datagram of 1200 bytes is answered
        padded = Bytes.new(1200)
        small.copy_to(padded)
        server.receive(padded, pair.now)
        server.transmit(pair.now).should_not be_nil
      end
    end

    describe "a peer whose address changes" do
      home = Socket::IPAddress.new("192.0.2.1", 1000)
      other_port = Socket::IPAddress.new("192.0.2.1", 2000)
      other_host = Socket::IPAddress.new("198.51.100.7", 1000)

      connected = -> do
        pair = Pair.new
        pair.client_address = home
        pair.run_until { pair.client.handshake_confirmed? && pair.server.handshake_confirmed? }
        pair
      end
      # a response under way
      download = ->(pair : Pair) do
        stream = pair.client.open_stream
        stream.write("go".to_slice)
        pair.flush
        {pair.server.accept?.not_nil!, stream}
      end
      lose_all = ->(_datagram : Bytes, _to_server : Bool) { [] of Bytes }
      altered = ->(datagram : Bytes) do
        copy = datagram.dup
        copy[copy.size - 1] ^= 1
        copy
      end

      it "is followed to another port, and keeps what the path taught" do
        pair = connected.call
        peer, stream = download.call(pair)
        data = Random.new(1).random_bytes(200_000)
        transfer(pair, peer, stream, data).should eq(data)
        window = pair.server.recovery.congestion_window
        window.should be > QUIC::Recovery::INITIAL_WINDOW

        pair.client_address = other_port
        pair.client.inject(QUIC::Frame::Ping.new)
        pair.flush
        pair.server.remote_address.should eq(other_port)
        pair.server.recovery.congestion_window.should be >= window
        # one challenge, to see whether the client is still at the old one
        pair.astray.should eq(1200)
      end

      it "starts over with the path to another host" do
        pair = connected.call
        peer, stream = download.call(pair)
        data = Random.new(1).random_bytes(200_000)
        transfer(pair, peer, stream, data).should eq(data)

        pair.client_address = other_host
        pair.client.inject(QUIC::Frame::Ping.new)
        pair.flush
        pair.server.remote_address.should eq(other_host)
        pair.server.recovery.congestion_window.should eq(QUIC::Recovery::INITIAL_WINDOW)
      end

      it "gets the rest of a response" do
        pair = connected.call
        peer, stream = download.call(pair)
        first = Random.new(1).random_bytes(100_000)
        peer.write_available(first)
        pair.server.transmit(pair.now) # lost
        pair.client_address = other_host
        pair.client.inject(QUIC::Frame::Ping.new)
        received = IO::Memory.new
        pair.run_until { received.write(read_all(stream)); received.size >= first.size }
        received.to_slice.should eq(first)
      end

      it "gets three times what it sent, at most, until it answers" do
        pair = connected.call
        peer, _ = download.call(pair)
        # whoever sends from there does not answer
        pair.client.inject(QUIC::Frame::Ping.new)
        ping = pair.client.transmit(pair.now).not_nil!
        peer.write_available(Bytes.new(100_000))
        pair.server.receive(ping.dup, pair.now, other_host)
        sent = 0
        while datagram = pair.server.transmit(pair.now)
          sent += datagram.size if pair.server.destination == other_host
        end
        sent.should be > 0
        sent.should be <= ping.size * 3
        pair.server.remote_address.should eq(home)
      end

      it "is found again where it was, when the packet was sent on by someone else" do
        pair = connected.call
        peer, stream = download.call(pair)
        pair.client.inject(QUIC::Frame::Ping.new)
        ping = pair.client.transmit(pair.now).not_nil!
        pair.server.receive(ping.dup, pair.now, other_host)
        data = Random.new(1).random_bytes(200_000)
        start = pair.now
        transfer(pair, peer, stream, data).should eq(data)
        (pair.now - start).should be < 1.second
        pair.server.remote_address.should eq(home)
      end

      it "is looked for at the last address, when the new one never answers" do
        pair = connected.call
        pair.client.inject(QUIC::Frame::Ping.new)
        ping = pair.client.transmit(pair.now).not_nil!
        pair.server.receive(ping.dup, pair.now, other_host)
        pair.filter = lose_all
        pair.pass(10.seconds)
        pair.filter = nil
        peer = pair.server.open_stream
        peer.write_available("hello".to_slice)
        pair.server.transmit(pair.now)
        pair.server.destination.should eq(home)
      end

      it "is not followed by a packet that is altered, repeated or late" do
        pair = connected.call
        pair.client.inject(QUIC::Frame::Ping.new)
        late = pair.client.transmit(pair.now).not_nil!
        pair.client.inject(QUIC::Frame::Ping.new)
        newest = pair.client.transmit(pair.now).not_nil!
        pair.server.receive(altered.call(newest), pair.now, other_host)
        pair.server.receive(newest.dup, pair.now, home)
        pair.server.receive(newest.dup, pair.now, other_host)
        pair.server.receive(late.dup, pair.now, other_host)
        while pair.server.transmit(pair.now)
          pair.server.destination.should eq(home)
        end
      end

      it "is not followed by a packet that only probes the path, but answered there" do
        pair = connected.call
        pair.pass(1.second)
        pair.client.inject(QUIC::Frame::PathChallenge.new(Bytes.new(8, 7_u8)))
        probe = pair.client.transmit(pair.now).not_nil!
        pair.server.receive(probe.dup, pair.now, other_host)
        answer = pair.server.transmit(pair.now).not_nil!
        pair.server.destination.should eq(other_host)
        answer.size.should be <= probe.size
        peer = pair.server.open_stream
        peer.write_available("hello".to_slice)
        pair.server.transmit(pair.now)
        pair.server.destination.should eq(home)
      end

      it "is not followed before the handshake is confirmed" do
        pair = Pair.new
        pair.client_address = home
        first = pair.client.transmit(pair.now).not_nil!
        config = QUIC::Config.new
        header = QUIC::Packet.parse(first, 8)
        server = QUIC::Connection.server(config, TestTLS.server_context, pair.now,
          scid: QUIC::ConnectionID.random(8), dcid: header.scid, initial_dcid: header.dcid)
        server.remote_address = home
        server.receive(first.dup, pair.now, other_host)
        server.transmit(pair.now).should be_nil
        server.receive(first.dup, pair.now, home)
        server.transmit(pair.now).should_not be_nil
      end
    end

    describe "sending" do
      it "has more in flight than waits to be sent" do
        config = QUIC::Config.new
        config.send_buffer_size = 20_000
        pair = Pair.connected(config)
        stream = pair.client.open_stream
        written = stream.write_available(Bytes.new(100_000))
        written.should eq(20_000)
        pair.client.transmit(pair.now)
        # room for what left, though nothing is acknowledged
        stream.write_available(Bytes.new(100_000)).should be > 1000
      end

      it "spreads a window over the round trip" do
        pair = Pair.connected
        pair.pass(1.second)
        stream = pair.client.open_stream
        stream.write_available(Bytes.new(200_000))
        # what the client sends takes 50 ms to be acknowledged
        sent = 0
        10.times do
          acks = [] of Bytes
          while datagram = pair.client.transmit(pair.now)
            sent += 1
            pair.server.receive(datagram.dup, pair.now)
          end
          while datagram = pair.server.transmit(pair.now)
            acks << datagram
          end
          pair.now += 50.milliseconds
          acks.each { |ack| pair.client.receive(ack.dup, pair.now) }
          pair.client.handle_timeout(pair.now)
        end
        burst = 0
        while pair.client.transmit(pair.now)
          burst += 1
        end
        pair.client.recovery.congestion_window.should be > 20 * 1200
        burst.should be <= 13
        pair.client.timeout(pair.now).not_nil!.should be < pair.now + 50.milliseconds
      end

      it "sends urgent streams first, and whole ones one after the other" do
        pair = Pair.connected
        streams = Array.new(5) { pair.client.open_stream }
        streams[0].prioritize(5, whole: false)
        streams[1].prioritize(2, whole: true)
        streams[2].prioritize(2, whole: true)
        streams[3].prioritize(0, whole: false)
        streams[4].prioritize(0, whole: false)
        streams.each { |stream| stream.write_available(Bytes.new(30_000)); stream.close_write }
        # in the order they end
        order = [] of UInt64
        peers = [] of QUIC::Stream
        until order.size == 5
          datagram = pair.client.transmit(pair.now)
          pair.server.receive(datagram, pair.now) if datagram
          while peer = pair.server.accept?
            peers << peer
          end
          peers.each { |peer| order << peer.id if !order.includes?(peer.id) && (read_all(peer); peer.read_available(Bytes.new(1)) == 0) }
          next if datagram
          if answer = pair.server.transmit(pair.now)
            pair.client.receive(answer, pair.now)
          else
            pair.advance
          end
        end
        order.should eq([streams[3], streams[4], streams[1], streams[2], streams[0]].map(&.id))
      end

      it "takes turns between a whole stream and those that share" do
        queue = QUIC::SendQueue.new
        pair = Pair.connected
        whole, first, second = Array.new(3) { pair.client.open_stream }
        whole.set_priority(3, true)
        {whole, first, second}.each { |stream| queue.push(stream) }
        turns = Array.new(6) { queue.shift?.not_nil!.tap { |stream| queue.again(stream) } }
        turns.should eq([whole, first, whole, second, whole, first])
      end
    end

    describe "receiving" do
      it "opens a wider window to a stream that is read as fast as it comes" do
        pair = Pair.connected
        stream = pair.client.open_stream
        stream.write_available(Bytes.new(1))
        pair.flush
        peer = pair.server.accept?.not_nil!
        peer.recv_window.should eq(262_144)
        data = Random.new(3).random_bytes(3_000_000)
        transfer(pair, stream, peer, data).size.should eq(data.size + 1)
        peer.recv_window.should eq(786_432)
      end

      it "keeps the window of a stream whose reader is slow" do
        pair = Pair.connected
        stream = pair.client.open_stream
        stream.write_available(Bytes.new(1))
        pair.flush
        peer = pair.server.accept?.not_nil!
        buffer = Bytes.new(100_000)
        20.times do
          stream.write_available(Bytes.new(262_144))
          pair.pass(100.milliseconds)
          peer.read_available(buffer)
        end
        peer.recv_window.should eq(262_144)
      end
    end

    describe "key update" do
      it "still reads what was sent with the keys before" do
        pair = Pair.connected
        stream = pair.client.open_stream
        stream.write("first".to_slice)
        pair.pass(1.second)
        peer = pair.server.accept?.not_nil!
        read_all(peer)

        stream.write("in flight".to_slice)
        in_flight = pair.client.transmit(pair.now).not_nil!
        pair.server.inject(QUIC::Frame::Ping.new)
        pair.server.update_keys!.should be_true
        pair.server.transmit(pair.now)
        pair.server.receive(in_flight, pair.now)
        String.new(read_all(peer)).should eq("in flight")
      end

      it "refuses an update before the last one was answered" do
        pair = Pair.connected
        pair.pass(1.second)
        2.times do
          pair.client.force_key_update
          pair.client.inject(QUIC::Frame::Ping.new)
          pair.server.receive(pair.client.transmit(pair.now).not_nil!, pair.now)
        end
        pair.server.close_error.not_nil!.code.should eq(QUIC::TransportError::Code::KEY_UPDATE_ERROR.value)
      end

      it "follows the peer's update and keeps carrying data" do
        pair = Pair.connected
        stream = pair.client.open_stream
        stream.write("before".to_slice)
        pair.pass(1.second)
        peer = pair.server.accept?.not_nil!
        String.new(read_all(peer)).should eq("before")

        pair.client.update_keys!.should be_true
        pair.client.key_phase.should be_true
        stream.write("after".to_slice)
        pair.pass(1.second)
        String.new(read_all(peer)).should eq("after")
        pair.server.key_phase.should be_true

        # and again, from the other side, once the client acknowledged a
        # packet protected with the new keys
        pair.server.update_keys!.should be_false
        peer.write("second".to_slice)
        pair.pass(1.second)
        String.new(read_all(stream)).should eq("second")
        pair.server.update_keys!.should be_true
        peer.write("third".to_slice)
        pair.pass(1.second)
        String.new(read_all(stream)).should eq("third")
        pair.client.key_phase.should be_false
        pair.client.open?.should be_true
      end

      it "does not update again before the peer answered" do
        pair = Pair.connected
        pair.client.inject(QUIC::Frame::Ping.new)
        pair.pass(1.second)
        pair.client.update_keys!.should be_true
        pair.client.update_keys!.should be_false
      end
    end
  end
end
