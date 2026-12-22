require "../spec_helper"
require "../support/h3"
require "../support/relay"

private alias W = HTTP3::Wire

private def varints(*values : Int) : Bytes
  io = IO::Memory.new
  values.each { |value| QUIC::VarInt.write(io, value) }
  io.to_slice
end

private def cat(*parts : Bytes) : Bytes
  io = IO::Memory.new
  parts.each { |part| io.write(part) }
  io.to_slice
end

if HTTP3::Server.available?
  describe HTTP3::Server do
    describe "requests" do
      it "answers a GET request" do
        H3Spec.with_client do |client|
          response = client.request("GET", "/hello?x=1")
          response.status.should eq(200)
          response.text.should eq("GET /hello?x=1 HTTP/3.0 body=none from=known")
          response.headers["content-type"].should eq("text/plain")
          response.headers["content-length"].should eq(response.body.size.to_s)
        end
      end

      it "answers a HEAD request without a body" do
        H3Spec.with_client do |client|
          response = client.request("HEAD", "/hello")
          response.status.should eq(200)
          response.body.should be_empty
          response.headers["content-length"].should eq("41")
        end
      end

      it "gives the handler the body of a request" do
        H3Spec.with_client do |client|
          data = Random::Secure.random_bytes(600_000)
          response = client.request("POST", "/echo", body: data)
          response.status.should eq(200)
          response.body.should eq(data)
        end
      end

      it "takes a body split in many DATA frames, with frames of unknown types between" do
        H3Spec.with_client do |client|
          stream = client.stream
          stream.write(cat(W.frame(0x21_u64, "grease".to_slice), H3Client.headers(H3Client.fields("POST", "/echo"))))
          10.times do |i|
            stream.write(H3Client.data("part#{i};"))
            stream.write(W.frame(0x40_u64 + 0x1f * 3, Bytes.new(i)))
          end
          stream.close_write
          client.read(stream).text.should eq((0...10).join { |i| "part#{i};" })
        end
      end

      it "sends large responses" do
        H3Spec.with_client do |client|
          response = client.request("GET", "/big?n=100")
          response.body.size.should eq(1_638_400)
          response.body.all?(0x61_u8).should be_true
        end
      end

      it "serves many requests at once on one connection" do
        H3Spec.with_client do |client|
          done = Channel(Bool).new
          40.times do |i|
            spawn do
              body = "request #{i} " * (i + 1)
              done.send(client.request("POST", "/echo", body: body).text == body)
            rescue
              done.send(false)
            end
          end
          40.times { done.receive.should be_true }
        end
      end

      it "gives the handler ordinary headers: Host, one Cookie, no pseudo-header" do
        H3Spec.with_client do |client|
          response = client.request("GET", "/headers", [{"cookie", "a=1"}, {"x-thing", "v"}, {"cookie", "b=2"}])
          headers = Hash(String, Array(String)).from_json(response.text)
          headers["Host"].should eq(["localhost"])
          headers["Cookie"].should eq(["a=1; b=2"])
          headers["x-thing"].should eq(["v"])
          headers.keys.none?(&.starts_with?(':')).should be_true
        end
      end

      it "sends lowercase fields, and none that describes a connection" do
        H3Spec.with_client do |client|
          response = client.request("GET", "/headers")
          response.headers["x-mixed-case"].should eq("kept")
          response.headers["set-cookie"].should eq("a=b")
          response.headers.has_key?("connection").should be_false
          response.headers.keys.should eq(response.headers.keys.map(&.downcase))
        end
      end

      it "sends statuses without a body" do
        H3Spec.with_client do |client|
          response = client.request("GET", "/status?code=204")
          response.status.should eq(204)
          response.headers.has_key?("content-length").should be_false
          client.request("GET", "/status?code=404").status.should eq(404)
        end
      end

      it "sends early hints before the response" do
        H3Spec.with_client do |client|
          stream = client.stream
          stream.write(H3Client.headers(H3Client.fields("GET", "/hints")))
          stream.close_write
          sections = [] of Array({String, String})
          while type = W.varint?(stream)
            payload = Bytes.new(W.varint(stream).to_i)
            stream.read_fully(payload)
            sections << QPACK::Decoder.decode(payload, 65_536) if type == W::HEADERS
          end
          sections.map(&.first).should eq([{":status", "103"}, {":status", "103"}, {":status", "200"}])
          sections[1].should contain({"link", "</1.css>; rel=preload"})
        end
      end

      it "answers 500 when the handler raises" do
        H3Spec.with_client do |client|
          client.request("GET", "/boom").status.should eq(500)
          client.request("GET", "/").status.should eq(200)
        end
      end

      it "resets the stream when the handler raises after the response started" do
        H3Spec.with_client do |client|
          stream = client.stream
          stream.write(H3Client.headers(H3Client.fields("GET", "/late-boom")))
          stream.close_write
          client.reset_code(stream).should eq(HTTP3::Code::INTERNAL_ERROR)
          client.request("GET", "/").status.should eq(200)
        end
      end

      it "tells a client to stop sending a body the handler did not read" do
        H3Spec.with_client do |client|
          stream = client.stream
          stream.write(H3Client.headers(H3Client.fields("POST", "/ignore-body")))
          stream.write(H3Client.data("some"))
          client.read(stream).text.should eq("ignored")
          deadline = Time.instant + 2.seconds
          until stream.stop_received || Time.instant > deadline
            sleep 5.milliseconds
          end
          stream.stop_received.should eq(HTTP3::Code::NO_ERROR.value)
        end
      end

      it "accepts a trailer section, and drops it" do
        H3Spec.with_client do |client|
          bytes = cat(H3Client.headers(H3Client.fields("POST", "/echo")), H3Client.data("body"), H3Client.headers([{"x-trailer", "1"}]))
          client.raw(bytes).text.should eq("body")
        end
      end

      it "announces its settings on a control stream" do
        H3Spec.with_client do |client|
          stream = client.connection.accept.not_nil!
          stream.bidirectional?.should be_false
          stream.read_timeout = 2.seconds
          W.varint(stream).should eq(W::STREAM_CONTROL)
          W.varint(stream).should eq(W::SETTINGS)
          payload = Bytes.new(W.varint(stream).to_i)
          stream.read_fully(payload)
          io = IO::Memory.new(payload)
          W.varint(io).should eq(W::SETTINGS_MAX_FIELD_SECTION_SIZE)
          W.varint(io).should eq(16_384)
          W.varint?(io).should be_nil
        end
      end
    end

    describe "malformed requests" do
      {
        "an uppercase field name"             => H3Client.fields(extra: [{"X-Upper", "1"}]),
        "an uppercase copy of a field name"   => H3Client.fields(extra: [{"x-copy", "1"}, {"X-Copy", "2"}]),
        "a field of a connection"             => H3Client.fields(extra: [{"connection", "close"}]),
        "transfer-encoding"                   => H3Client.fields(extra: [{"transfer-encoding", "chunked"}]),
        "te other than trailers"              => H3Client.fields(extra: [{"te", "gzip"}]),
        "no :method"                          => [{":scheme", "https"}, {":authority", "localhost"}, {":path", "/"}],
        "no :path"                            => [{":method", "GET"}, {":scheme", "https"}, {":authority", "localhost"}],
        "no :scheme"                          => H3Client.fields(scheme: nil),
        "an empty :path"                      => H3Client.fields(path: ""),
        "a :path that is not a path"          => H3Client.fields(path: "hello"),
        "two :method"                         => H3Client.fields(extra: [{":method", "POST"}]),
        "a pseudo-header after a field"       => [{":method", "GET"}, {":scheme", "https"}, {":authority", "localhost"}, {"x-a", "1"}, {":path", "/"}],
        "an unknown pseudo-header"            => H3Client.fields(extra: [{":status", "200"}]),
        "neither :authority nor host"         => H3Client.fields(authority: nil),
        "an empty :authority"                 => H3Client.fields(authority: ""),
        "a host that differs from :authority" => H3Client.fields(extra: [{"host", "other"}]),
        "userinfo in :authority"              => H3Client.fields(authority: "user@localhost"),
        "a line feed in a value"              => H3Client.fields(extra: [{"x-a", "a\nb"}]),
        "a space in a field name"             => H3Client.fields(extra: [{"x a", "1"}]),
        "an invalid content-length"           => H3Client.fields(extra: [{"content-length", "1x"}]),
        "content-length without a body"       => H3Client.fields(extra: [{"content-length", "5"}]),
      }.each do |what, fields|
        it "refuses #{what}, and keeps the connection" do
          H3Spec.with_client do |client|
            stream = client.stream
            stream.write(H3Client.headers(fields))
            stream.close_write
            client.reset_code(stream).should eq(HTTP3::Code::MESSAGE_ERROR)
            client.request("GET", "/").status.should eq(200)
          end
        end
      end

      it "takes a request with a host and no :authority" do
        H3Spec.with_client do |client|
          client.send(H3Client.fields(authority: nil, extra: [{"host", "localhost"}])).status.should eq(200)
        end
      end

      it "refuses a body larger than its content-length" do
        H3Spec.with_client do |client|
          stream = client.stream
          stream.write(cat(H3Client.headers(H3Client.fields("POST", "/echo", extra: [{"content-length", "3"}])), H3Client.data("four")))
          stream.close_write
          client.reset_code(stream).should eq(HTTP3::Code::MESSAGE_ERROR)
        end
      end

      it "refuses a body smaller than its content-length" do
        H3Spec.with_client do |client|
          stream = client.stream
          stream.write(cat(H3Client.headers(H3Client.fields("POST", "/echo", extra: [{"content-length", "9"}])), H3Client.data("four")))
          stream.close_write
          client.reset_code(stream).should eq(HTTP3::Code::MESSAGE_ERROR)
        end
      end

      it "takes a body of the size of its content-length" do
        H3Spec.with_client do |client|
          client.request("POST", "/echo", [{"content-length", "4"}], "four").text.should eq("four")
        end
      end

      it "refuses a stream that ends before its header section" do
        H3Spec.with_client do |client|
          stream = client.stream
          stream.close_write
          client.reset_code(stream).should eq(HTTP3::Code::REQUEST_INCOMPLETE)
        end
      end

      it "refuses a field section larger than the limit" do
        H3Spec.with_client do |client|
          stream = client.stream
          stream.write(H3Client.headers(H3Client.fields(extra: [{"x-large", "ÿ" * 9000}])))
          stream.close_write
          client.reset_code(stream).should eq(HTTP3::Code::EXCESSIVE_LOAD)
          client.request("GET", "/").status.should eq(200)
        end
      end

      it "refuses many small fields that count for more than the limit" do
        H3Spec.with_client do |client|
          stream = client.stream
          stream.write(H3Client.headers(H3Client.fields(extra: Array.new(500) { |i| {"x-#{i}", ""} })))
          stream.close_write
          client.reset_code(stream).should eq(HTTP3::Code::EXCESSIVE_LOAD)
        end
      end

      it "refuses a request whose header section does not come in time" do
        config = HTTP3::Config.new
        config.header_timeout = 200.milliseconds
        H3Spec.with_client(config) do |client|
          stream = client.stream
          frame = H3Client.headers(H3Client.fields)
          stream.write(frame[0, 5])
          client.reset_code(stream).should eq(HTTP3::Code::REQUEST_REJECTED)
          client.request("GET", "/").status.should eq(200)
        end
      end

      it "refuses a header section sent a byte at a time for longer than the timeout" do
        config = HTTP3::Config.new
        config.header_timeout = 300.milliseconds
        H3Spec.with_client(config) do |client|
          stream = client.stream
          frame = H3Client.headers(H3Client.fields(extra: [{"x-pad", "p" * 64}]))
          spawn do
            frame.each do |byte|
              stream.write(Bytes[byte])
              sleep 20.milliseconds
            end
          rescue IO::Error | QUIC::Error
          end
          client.reset_code(stream).should eq(HTTP3::Code::REQUEST_REJECTED)
        end
      end
    end

    describe "slow clients" do
      slow = -> do
        config = HTTP3::Config.new
        config.read_timeout = config.write_timeout = 300.milliseconds
        config
      end

      it "gives up on a body that comes a byte at a time" do
        H3Spec.with_client(slow.call) do |client|
          stream = client.stream
          stream.write(H3Client.headers(H3Client.fields("POST", "/read-error")))
          spawn do
            100.times do
              stream.write(H3Client.data("x"))
              sleep 50.milliseconds
            end
          rescue IO::Error | QUIC::Error
          end
          started = Time.instant
          client.read(stream).text.should contain("error")
          (Time.instant - started).should be < 2.seconds
        end
      end

      it "waits for any byte when there is no minimum rate" do
        config = slow.call
        config.min_transfer_rate = 0
        H3Spec.with_client(config) do |client|
          stream = client.stream
          stream.write(H3Client.headers(H3Client.fields("POST", "/echo")))
          20.times do
            stream.write(H3Client.data("x"))
            sleep 50.milliseconds
          end
          stream.close_write
          client.read(stream).text.should eq("x" * 20)
        end
      end

      it "gives up on a client that does not take the response" do
        small = QUIC::Config.new
        small.max_stream_data = 20_000_u64
        H3Spec.with_server(slow.call) do |port|
          client = H3Client.new(port, config: small)
          stream = client.stream
          stream.write(H3Client.headers(H3Client.fields("GET", "/big?n=100")))
          stream.close_write
          started = Time.instant
          # a little now and then keeps the stream moving, not fast enough
          buffer = Bytes.new(16)
          expect_raises(QUIC::StreamError) do
            loop do
              stream.read_fully(buffer)
              sleep 20.milliseconds
              raise "still served" if Time.instant - started > 4.seconds
            end
          end
          client.request("GET", "/").status.should eq(200)
        ensure
          client.try(&.close)
        end
      end

      it "gives up on a client that does not take the end of a small response" do
        small = QUIC::Config.new
        small.max_stream_data = 100_u64
        H3Spec.with_server(slow.call) do |port|
          client = H3Client.new(port, config: small)
          stream = client.stream
          stream.write(H3Client.headers(H3Client.fields("GET", "/big?n=1")))
          stream.close_write
          sleep 1.second
          expect_raises(QUIC::StreamError) { client.read(stream) }
        ensure
          client.try(&.close)
        end
      end

      it "keeps the connection of a client that waits for a slow handler" do
        config = HTTP3::Config.new
        config.quic.max_idle_timeout = 400.milliseconds
        H3Spec.with_client(config) do |client|
          client.request("GET", "/slow?ms=1500").text.should eq("slow")
        end
      end

      it "resets a request the client gave up on, instead of answering it" do
        H3Spec.with_client do |client|
          stream = client.stream
          stream.write(H3Client.headers(H3Client.fields("POST", "/echo")))
          stream.write(H3Client.data("some"))
          stream.flush_acknowledged(2.seconds)
          stream.reset(HTTP3::Code::REQUEST_CANCELLED.value)
          client.reset_code(stream).should eq(HTTP3::Code::REQUEST_CANCELLED)
        end
      end
    end

    describe "priorities" do
      update = ->(id : Int32, value : String) { W.frame(W::PRIORITY_UPDATE, cat(varints(id), value.to_slice)) }
      # Asks for two large responses at once. Returns how many bytes of the
      # first had come when the second was over.
      race = ->(client : H3Client, first : String?, second : String?, extra : Array({String, String})) do
        streams = {first, second}.map do |priority|
          headers = extra.dup
          headers << {"priority", priority} if priority
          stream = client.stream
          stream.write(H3Client.headers(H3Client.fields("GET", "/big?n=60", extra: headers)))
          stream.close_write
          stream
        end
        counts = [0, 0]
        done = Channel(Int32).new(2)
        streams.each_with_index do |stream, i|
          spawn do
            buffer = Bytes.new(16_384)
            while (count = stream.read(buffer)) > 0
              counts[i] += count
            end
            done.send(i)
          end
        end
        winner = done.receive
        behind = counts[1 - winner]
        done.receive
        {winner, behind}
      end

      it "sends the more urgent response first" do
        H3Spec.with_client do |client|
          winner, behind = race.call(client, "u=6", "u=1", [] of {String, String})
          winner.should eq(1)
          behind.should be < 700_000
        end
      end

      it "does not let one client of a proxy go before the others" do
        H3Spec.with_client do |client|
          _, behind = race.call(client, "u=7, i", "u=0, i", [{"via", "2 proxy"}])
          behind.should be > 700_000
        end
      end

      it "takes a priority from the control stream, before and after the request" do
        H3Spec.with_client do |client|
          client.control.write(update.call(0, "u=7"))
          client.control.write(update.call(4, "u=0"))
          client.control.flush_acknowledged(2.seconds)
          race.call(client, "u=0", "u=7", [] of {String, String})[0].should eq(1)
          client.control.write(update.call(0, "u=1"))
          client.request("GET", "/").status.should eq(200)
        end
      end

      {
        "a push"                             => {W.frame(W::PRIORITY_UPDATE_PUSH, Bytes[0]), HTTP3::Code::ID_ERROR},
        "a stream the client can't open yet" => {W.frame(W::PRIORITY_UPDATE, varints(4000)), HTTP3::Code::ID_ERROR},
        "a stream that carries no request"   => {W.frame(W::PRIORITY_UPDATE, varints(2)), HTTP3::Code::ID_ERROR},
        "nothing"                            => {W.frame(W::PRIORITY_UPDATE, Bytes.empty), HTTP3::Code::FRAME_ERROR},
      }.each do |what, (bytes, code)|
        it "closes the connection on a PRIORITY_UPDATE for #{what}" do
          H3Spec.with_client do |client|
            client.control.write(bytes)
            client.closed_with.should eq(code)
          end
        end
      end

      it "closes the connection on a PRIORITY_UPDATE on a request stream" do
        H3Spec.with_client do |client|
          stream = client.stream
          stream.write(update.call(0, "u=1"))
          client.closed_with.should eq(HTTP3::Code::FRAME_UNEXPECTED)
        end
      end

      it "closes a connection that floods it with PRIORITY_UPDATE frames" do
        H3Spec.with_client do |client|
          spawn do
            20_000.times { client.control.write(update.call(0, "u=1")) }
          rescue IO::Error | QUIC::Error
          end
          client.closed_with.should eq(HTTP3::Code::EXCESSIVE_LOAD)
        end
      end
    end

    describe "connection errors" do
      {
        "DATA before the header section"             => {H3Client.data("early"), HTTP3::Code::FRAME_UNEXPECTED},
        "SETTINGS on a request stream"               => {W.frame(W::SETTINGS, Bytes.empty), HTTP3::Code::FRAME_UNEXPECTED},
        "GOAWAY on a request stream"                 => {W.varint_frame(W::GOAWAY, 0_u64), HTTP3::Code::FRAME_UNEXPECTED},
        "PUSH_PROMISE from a client"                 => {W.frame(W::PUSH_PROMISE, Bytes[0]), HTTP3::Code::FRAME_UNEXPECTED},
        "a frame type of HTTP/2 (PRIORITY)"          => {W.frame(0x02_u64, Bytes.new(5)), HTTP3::Code::FRAME_UNEXPECTED},
        "a frame type of HTTP/2 (PING)"              => {W.frame(0x06_u64, Bytes.new(8)), HTTP3::Code::FRAME_UNEXPECTED},
        "a truncated frame"                          => {cat(varints(W::HEADERS, 50), Bytes.new(10)), HTTP3::Code::FRAME_ERROR},
        "a truncated frame header"                   => {Bytes[0x01], HTTP3::Code::FRAME_ERROR},
        "a field section that needs a dynamic table" => {W.frame(W::HEADERS, Bytes[0x02, 0x00, 0x80]), HTTP3::Code::QPACK_DECOMPRESSION_FAILED},
        "a field section that is not one"            => {W.frame(W::HEADERS, Bytes[0x00, 0x00, 0xff, 0xff, 0xff]), HTTP3::Code::QPACK_DECOMPRESSION_FAILED},
        "DATA after the trailer section"             => {cat(H3Client.headers(H3Client.fields("POST", "/echo")), H3Client.data("a"), H3Client.headers([{"x-t", "1"}]), H3Client.data("b")), HTTP3::Code::FRAME_UNEXPECTED},
        "a second trailer section"                   => {cat(H3Client.headers(H3Client.fields("POST", "/echo")), H3Client.headers([{"x-t", "1"}]), H3Client.headers([{"x-t", "2"}])), HTTP3::Code::FRAME_UNEXPECTED},
        "a truncated DATA frame"                     => {cat(H3Client.headers(H3Client.fields("POST", "/echo")), varints(W::DATA, 10), "abc".to_slice), HTTP3::Code::FRAME_ERROR},
      }.each do |what, (bytes, code)|
        it "closes the connection on #{what}" do
          H3Spec.with_client do |client|
            stream = client.stream
            stream.write(bytes)
            stream.close_write
            client.closed_with.should eq(code)
          end
        end
      end

      it "refuses a trailer section with a pseudo-header, and keeps the connection" do
        H3Spec.with_client do |client|
          stream = client.stream
          stream.write(cat(H3Client.headers(H3Client.fields("POST", "/echo")), H3Client.data("a"), H3Client.headers([{":path", "/"}])))
          stream.close_write
          client.reset_code(stream).should eq(HTTP3::Code::MESSAGE_ERROR)
          client.request("GET", "/").status.should eq(200)
        end
      end
    end

    describe "control stream" do
      {
        "a second control stream" => {W::STREAM_CONTROL, W.frame(W::SETTINGS, Bytes.empty), HTTP3::Code::STREAM_CREATION_ERROR},
        "a push stream"           => {W::STREAM_PUSH, varints(0), HTTP3::Code::STREAM_CREATION_ERROR},
      }.each do |what, (type, bytes, code)|
        it "closes the connection on #{what}" do
          H3Spec.with_client do |client|
            client.uni(type).write(bytes)
            client.closed_with.should eq(code)
          end
        end
      end

      {
        "a second SETTINGS frame"                => {W.frame(W::SETTINGS, Bytes.empty), HTTP3::Code::FRAME_UNEXPECTED},
        "DATA"                                   => {H3Client.data("x"), HTTP3::Code::FRAME_UNEXPECTED},
        "HEADERS"                                => {H3Client.headers(H3Client.fields), HTTP3::Code::FRAME_UNEXPECTED},
        "a frame type of HTTP/2 (WINDOW_UPDATE)" => {W.frame(0x08_u64, Bytes.new(4)), HTTP3::Code::FRAME_UNEXPECTED},
        "CANCEL_PUSH for a push never promised"  => {W.varint_frame(W::CANCEL_PUSH, 0_u64), HTTP3::Code::ID_ERROR},
        "MAX_PUSH_ID that decreases"             => {cat(W.varint_frame(W::MAX_PUSH_ID, 8_u64), W.varint_frame(W::MAX_PUSH_ID, 7_u64)), HTTP3::Code::ID_ERROR},
        "GOAWAY that increases"                  => {cat(W.varint_frame(W::GOAWAY, 4_u64), W.varint_frame(W::GOAWAY, 8_u64)), HTTP3::Code::ID_ERROR},
        "GOAWAY larger than its integer"         => {W.frame(W::GOAWAY, Bytes[0x01, 0x02]), HTTP3::Code::FRAME_ERROR},
        "GOAWAY that claims an enormous length"  => {varints(W::GOAWAY, 1 << 30), HTTP3::Code::EXCESSIVE_LOAD},
        "an empty GOAWAY"                        => {W.frame(W::GOAWAY, Bytes.empty), HTTP3::Code::FRAME_ERROR},
      }.each do |what, (bytes, code)|
        it "closes the connection on #{what} on the control stream" do
          H3Spec.with_client do |client|
            client.control.write(bytes)
            client.closed_with.should eq(code)
          end
        end
      end

      {
        "does not start with SETTINGS"   => {W.varint_frame(W::GOAWAY, 0_u64), HTTP3::Code::MISSING_SETTINGS},
        "has a setting of HTTP/2"        => {W.frame(W::SETTINGS, varints(0x04, 65_535)), HTTP3::Code::SETTINGS_ERROR},
        "has a setting twice"            => {W.frame(W::SETTINGS, varints(0x06, 1000, 0x06, 1000)), HTTP3::Code::SETTINGS_ERROR},
        "has a truncated setting"        => {W.frame(W::SETTINGS, varints(0x06)), HTTP3::Code::FRAME_ERROR},
        "has an enormous SETTINGS frame" => {varints(W::SETTINGS, 1_000_000), HTTP3::Code::EXCESSIVE_LOAD},
      }.each do |what, (bytes, code)|
        it "closes the connection when the control stream #{what}" do
          H3Spec.with_server do |port|
            client = H3Client.new(port, settings: false)
            client.uni(W::STREAM_CONTROL).write(bytes)
            client.closed_with.should eq(code)
          end
        end
      end

      it "takes settings it does not know, and other frames it does not know" do
        H3Spec.with_server do |port|
          client = H3Client.new(port, settings: false)
          control = client.uni(W::STREAM_CONTROL)
          control.write(W.frame(W::SETTINGS, varints(0x01, 4096, 0x07, 16, 0x06, 100_000, 0x4242, 7)))
          control.write(W.frame(0xf0700_u64, Bytes.new(6)))
          control.write(W.varint_frame(W::MAX_PUSH_ID, 3_u64))
          control.write(W.varint_frame(W::MAX_PUSH_ID, 9_u64))
          client.request("GET", "/").status.should eq(200)
          client.close
        end
      end

      it "closes the connection when the client closes its control stream" do
        H3Spec.with_client do |client|
          client.control.close_write
          client.closed_with.should eq(HTTP3::Code::CLOSED_CRITICAL_STREAM)
        end
      end

      it "closes the connection when the client resets its control stream" do
        H3Spec.with_client do |client|
          # once the server has read what makes it the control stream
          client.request("GET", "/").status.should eq(200)
          client.control.reset(0_u64)
          client.closed_with.should eq(HTTP3::Code::CLOSED_CRITICAL_STREAM)
        end
      end

      it "asks a client to stop sending a stream of an unknown type" do
        H3Spec.with_client do |client|
          stream = client.uni(0x21_u64)
          deadline = Time.instant + 2.seconds
          until stream.stop_received || Time.instant > deadline
            sleep 5.milliseconds
          end
          stream.stop_received.should eq(HTTP3::Code::STREAM_CREATION_ERROR.value)
          client.request("GET", "/").status.should eq(200)
        end
      end
    end

    describe "QPACK streams" do
      it "takes an encoder stream that sets the capacity to zero, and a decoder stream that cancels" do
        H3Spec.with_client do |client|
          client.uni(W::STREAM_QPACK_ENCODER).write(Bytes[0x20])
          client.uni(W::STREAM_QPACK_DECODER).write(Bytes[0x44])
          client.request("GET", "/").status.should eq(200)
          client.request("GET", "/").status.should eq(200)
        end
      end

      {
        "sets a capacity"               => Bytes[0x3f, 0x21],
        "inserts with a name reference" => Bytes[0xc1, 0x01, 0x61],
        "inserts with a literal name"   => Bytes[0x41, 0x61, 0x01, 0x62],
        "duplicates an entry"           => Bytes[0x00],
      }.each do |what, bytes|
        it "closes the connection when the encoder stream #{what}" do
          H3Spec.with_client do |client|
            client.uni(W::STREAM_QPACK_ENCODER).write(bytes)
            client.closed_with.should eq(HTTP3::Code::QPACK_ENCODER_STREAM_ERROR)
          end
        end
      end

      {
        "acknowledges a section"     => Bytes[0x80],
        "increments an insert count" => Bytes[0x01],
      }.each do |what, bytes|
        it "closes the connection when the decoder stream #{what}" do
          H3Spec.with_client do |client|
            client.uni(W::STREAM_QPACK_DECODER).write(bytes)
            client.closed_with.should eq(HTTP3::Code::QPACK_DECODER_STREAM_ERROR)
          end
        end
      end

      it "closes the connection on a second encoder stream" do
        H3Spec.with_client do |client|
          client.uni(W::STREAM_QPACK_ENCODER)
          client.uni(W::STREAM_QPACK_ENCODER)
          client.closed_with.should eq(HTTP3::Code::STREAM_CREATION_ERROR)
        end
      end

      it "closes the connection when a QPACK stream is closed" do
        H3Spec.with_client do |client|
          client.uni(W::STREAM_QPACK_DECODER).close_write
          client.closed_with.should eq(HTTP3::Code::CLOSED_CRITICAL_STREAM)
        end
      end
    end

    describe "abuse" do
      it "closes a connection that floods it with frames of unknown types" do
        config = HTTP3::Config.new
        config.control_burst = 50
        config.control_rate = 1
        H3Spec.with_client(config) do |client|
          stream = client.stream
          flood = IO::Memory.new
          200.times { W.frame(flood, 0x21_u64, Bytes.empty) }
          stream.write(flood.to_slice)
          client.closed_with.should eq(HTTP3::Code::EXCESSIVE_LOAD)
        end
      end

      it "closes a connection that floods it with empty DATA frames" do
        config = HTTP3::Config.new
        config.control_burst = 50
        config.control_rate = 1
        H3Spec.with_client(config) do |client|
          stream = client.stream
          flood = IO::Memory.new
          flood.write(H3Client.headers(H3Client.fields("POST", "/echo")))
          200.times { W.frame(flood, W::DATA, Bytes.empty) }
          stream.write(flood.to_slice)
          client.closed_with.should eq(HTTP3::Code::EXCESSIVE_LOAD)
        end
      end

      it "closes a connection that floods it with malformed requests" do
        config = HTTP3::Config.new
        config.control_burst = 20
        config.control_rate = 1
        H3Spec.with_client(config) do |client|
          60.times do
            stream = client.stream
            stream.write(H3Client.headers(H3Client.fields(extra: [{"connection", "close"}])))
            stream.close_write
          rescue QUIC::Error
            break
          end
          client.closed_with.should eq(HTTP3::Code::EXCESSIVE_LOAD)
        end
      end

      it "counts the handlers of cancelled requests against the limit" do
        config = HTTP3::Config.new
        config.quic.max_streams_bidi = 4_u64
        H3Spec.with_client(config) do |client|
          # four slow requests, cancelled at once: their handlers still run
          4.times do
            stream = client.stream
            stream.write(H3Client.headers(H3Client.fields("GET", "/slow?ms=1500")))
            # a reset drops what the server has not received yet
            stream.flush_acknowledged(2.seconds)
            stream.reset(HTTP3::Code::REQUEST_CANCELLED.value)
            stream.stop_reading(HTTP3::Code::REQUEST_CANCELLED.value)
          end
          # wait for the stream credit to come back
          stream = nil
          deadline = Time.instant + 3.seconds
          until stream || Time.instant > deadline
            begin
              stream = client.stream
            rescue QUIC::StreamLimitError
              sleep 10.milliseconds
            end
          end
          stream = stream.not_nil!
          stream.write(H3Client.headers(H3Client.fields("GET", "/")))
          stream.close_write
          client.reset_code(stream).should eq(HTTP3::Code::REQUEST_REJECTED)
        end
      end

      it "survives random bytes on request and control streams" do
        H3Spec.with_server do |port|
          30.times do |i|
            client = H3Client.new(port, settings: i.even?)
            5.times do
              stream = i % 3 == 0 ? client.uni(Random.rand(0_u64..4_u64)) : client.stream
              stream.write(Random::Secure.random_bytes(Random.rand(1..300)))
              stream.close_write if Random.rand(2) == 0
            rescue QUIC::Error | IO::Error
              break
            end
            client.close
          end
          client = H3Client.new(port)
          client.request("GET", "/").status.should eq(200)
          client.close
        end
      end
    end

    describe "#close" do
      it "tells clients to go away, serves the requests in flight, and closes" do
        server = HTTP3::Server.new(TestTLS.server_context(nil), H3Spec::HANDLER)
        port = server.bind("127.0.0.1", 0).port
        spawn { server.listen }
        client = H3Client.new(port)
        control = client.connection.accept.not_nil!
        control.read_timeout = 3.seconds
        W.varint(control).should eq(W::STREAM_CONTROL)
        W.varint(control).should eq(W::SETTINGS)
        control.skip(W.varint(control).to_i)

        slow = client.stream
        slow.write(H3Client.headers(H3Client.fields("GET", "/slow?ms=400")))
        slow.close_write
        sleep 50.milliseconds
        spawn { server.close(5.seconds) }

        W.varint(control).should eq(W::GOAWAY)
        W.varint(control)
        W.varint(control).should eq(4) # the stream after the request in flight

        # a request sent after that is refused, the one in flight is answered
        late = client.stream
        late.write(H3Client.headers(H3Client.fields("GET", "/")))
        late.close_write
        client.reset_code(late).should eq(HTTP3::Code::REQUEST_REJECTED)
        client.read(slow).text.should eq("slow")
        client.closed_with.should eq(HTTP3::Code::NO_ERROR)
      end

      it "waits until the client has the whole response, though packets are lost" do
        server = HTTP3::Server.new(TestTLS.server_context(nil), H3Spec::HANDLER)
        relay = LossyRelay.new(server.bind("127.0.0.1", 0).port)
        spawn { server.listen }
        client = H3Client.new(relay.port)
        slow = client.stream
        slow.write(H3Client.headers(H3Client.fields("GET", "/slow?ms=200")))
        slow.close_write
        sleep 100.milliseconds
        spawn { server.close(5.seconds) }

        # nothing gets through while the handler ends and for a while after
        relay.lossy = true
        sleep 300.milliseconds
        relay.lossy = false
        client.read(slow).text.should eq("slow")
        client.closed_with.should eq(HTTP3::Code::NO_ERROR)
      ensure
        relay.try(&.close)
      end

      it "does not wait for requests beyond its timeout" do
        server = HTTP3::Server.new(TestTLS.server_context(nil), H3Spec::HANDLER)
        port = server.bind("127.0.0.1", 0).port
        spawn { server.listen }
        client = H3Client.new(port)
        slow = client.stream
        slow.write(H3Client.headers(H3Client.fields("GET", "/slow?ms=5000")))
        slow.close_write
        sleep 50.milliseconds
        started = Time.instant
        server.close(200.milliseconds)
        (Time.instant - started).should be < 3.seconds
        client.closed_with.should eq(HTTP3::Code::NO_ERROR)
      end
    end
  end
else
  describe HTTP3::Server do
    it "says that the OpenSSL it is linked to is too old" do
      expect_raises(QUIC::TLS::UnsupportedError) do
        HTTP3::Server.new(OpenSSL::SSL::Context::Server.new, H3Spec::HANDLER)
      end
    end
  end
end
