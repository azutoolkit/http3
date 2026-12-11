require "../spec_helper"

private def decode(bytes : Bytes) : QUIC::Frame
  reader = QUIC::Reader.new(bytes)
  frame = QUIC::Frame.decode(reader)
  reader.done?.should be_true
  frame
end

private def decode(string : String) : QUIC::Frame
  decode(hex(string))
end

private def round_trip(frame : QUIC::Frame) : QUIC::Frame
  decode(frame.to_slice)
end

private def malformed(string : String)
  error = expect_raises(QUIC::TransportError) { decode(string) }
  error.code.should eq(QUIC::TransportError::Code::FRAME_ENCODING_ERROR.value)
end

describe QUIC::Frame do
  cid = QUIC::ConnectionID.new(hex("0102030405060708"))
  token = hex("000102030405060708090a0b0c0d0e0f")

  it "round trips every frame" do
    frames = [
      QUIC::Frame::Ping.new,
      QUIC::Frame::Ack.new([{10_u64, 20_u64}], 25_u64),
      QUIC::Frame::Ack.new([{90_u64, 100_u64}, {50_u64, 60_u64}, {0_u64, 0_u64}], 3_u64, {1_u64, 2_u64, 3_u64}),
      QUIC::Frame::ResetStream.new(4_u64, 0x10c_u64, 70_000_u64),
      QUIC::Frame::StopSending.new(8_u64, 0x10c_u64),
      QUIC::Frame::Crypto.new(1200_u64, "client hello".to_slice),
      QUIC::Frame::NewToken.new("token".to_slice),
      QUIC::Frame::Stream.new(0_u64, 0_u64, "GET".to_slice),
      QUIC::Frame::Stream.new(4_u64, 100_000_u64, "body".to_slice, fin: true),
      QUIC::Frame::Stream.new(4_u64, 5_u64, Bytes.empty, fin: true),
      QUIC::Frame::MaxData.new(1_u64 << 40),
      QUIC::Frame::MaxStreamData.new(4_u64, 65_536_u64),
      QUIC::Frame::MaxStreams.new(true, 100_u64),
      QUIC::Frame::MaxStreams.new(false, 3_u64),
      QUIC::Frame::DataBlocked.new(9_u64),
      QUIC::Frame::StreamDataBlocked.new(4_u64, 9_u64),
      QUIC::Frame::StreamsBlocked.new(true, 9_u64),
      QUIC::Frame::StreamsBlocked.new(false, 9_u64),
      QUIC::Frame::NewConnectionID.new(3_u64, 1_u64, cid, token),
      QUIC::Frame::RetireConnectionID.new(2_u64),
      QUIC::Frame::PathChallenge.new(hex("0102030405060708")),
      QUIC::Frame::PathResponse.new(hex("0102030405060708")),
      QUIC::Frame::ConnectionClose.new(0x0a_u64, 0x06_u64, "bad"),
      QUIC::Frame::ConnectionClose.new(0x101_u64, nil, "application"),
      QUIC::Frame::HandshakeDone.new,
    ] of QUIC::Frame

    frames.each { |frame| round_trip(frame).should eq(frame) }
  end

  it "reads a run of PADDING as one frame" do
    frame = decode("0000000000").as(QUIC::Frame::Padding)
    frame.size.should eq(5)
    frame.to_slice.should eq(Bytes.new(5))
  end

  it "reads the frames of a payload one after the other" do
    reader = QUIC::Reader.new(hex("01 0000 06 00 02 abcd 1e"))
    frames = [] of QUIC::Frame
    until reader.done?
      frames << QUIC::Frame.decode(reader)
    end
    frames.map(&.class).should eq([QUIC::Frame::Ping, QUIC::Frame::Padding, QUIC::Frame::Crypto, QUIC::Frame::HandshakeDone])
  end

  it "knows which frames elicit an acknowledgement" do
    QUIC::Frame::Ping.new.ack_eliciting?.should be_true
    QUIC::Frame::Padding.new.ack_eliciting?.should be_false
    QUIC::Frame::Ack.new([{0_u64, 0_u64}]).ack_eliciting?.should be_false
    QUIC::Frame::ConnectionClose.new(0_u64).ack_eliciting?.should be_false
    QUIC::Frame::Stream.new(0_u64, 0_u64, Bytes.empty).ack_eliciting?.should be_true
  end

  describe "STREAM" do
    it "takes the rest of the packet without a length" do
      frame = decode("08 04 616263").as(QUIC::Frame::Stream)
      frame.stream_id.should eq(4)
      frame.offset.should eq(0)
      frame.data.should eq("abc".to_slice)
      frame.fin.should be_false
    end

    it "reads offset, length and FIN" do
      frame = decode("0f 04 4400 03 616263").as(QUIC::Frame::Stream)
      frame.offset.should eq(1024)
      frame.data.should eq("abc".to_slice)
      frame.fin.should be_true
    end

    it "predicts its overhead" do
      {0_u64, 63_u64, 64_u64, 1_u64 << 20}.each do |offset|
        {0, 1, 63, 64, 1200}.each do |size|
          frame = QUIC::Frame::Stream.new(4_u64, offset, Bytes.new(size))
          frame.to_slice.size.should eq(size + QUIC::Frame::Stream.overhead(4_u64, offset, size))
        end
      end
    end

    it "refuses data that ends beyond 2^62 - 1" do
      malformed("0e 04 ffffffffffffffff 02 6162")
    end
  end

  describe "CRYPTO" do
    it "predicts its overhead" do
      {0_u64, 16_384_u64}.each do |offset|
        {1, 63, 64, 1200}.each do |size|
          QUIC::Frame::Crypto.new(offset, Bytes.new(size)).to_slice.size.should eq(size + QUIC::Frame::Crypto.overhead(offset, size))
        end
      end
    end
  end

  describe "ACK" do
    it "reads ranges from the largest down" do
      # largest 100, first range 10 (90..100), gap 28 (next top is 60), range 10, gap 48 (top 0), range 0
      frame = decode("02 4064 03 02 0a 1c 0a 30 00").as(QUIC::Frame::Ack)
      frame.largest.should eq(100)
      frame.delay.should eq(3)
      frame.ranges.should eq([{90_u64, 100_u64}, {50_u64, 60_u64}, {0_u64, 0_u64}])
      frame.ecn.should be_nil
    end

    it "reads ECN counts" do
      decode("03 05 00 00 05 01 02 03").as(QUIC::Frame::Ack).ecn.should eq({1_u64, 2_u64, 3_u64})
    end

    it "refuses a first range larger than the largest acknowledged" do
      malformed("02 05 00 00 06")
    end

    it "refuses a gap or a range that goes below zero" do
      malformed("02 0a 00 01 02 07 00")
      malformed("02 0a 00 01 02 00 07")
    end

    it "refuses a range count the frame does not hold" do
      malformed("02 0a 00 3f 00")
    end

    it "keeps a bounded number of ranges" do
      io = IO::Memory.new
      io.write_byte(0x02)
      QUIC::VarInt.write(io, 100_000)
      QUIC::VarInt.write(io, 0)
      QUIC::VarInt.write(io, 1000)
      QUIC::VarInt.write(io, 0)
      1000.times do
        QUIC::VarInt.write(io, 0)
        QUIC::VarInt.write(io, 0)
      end
      frame = decode(io.to_slice).as(QUIC::Frame::Ack)
      frame.ranges.size.should eq(QUIC::Frame::MAX_ACK_RANGES)
      frame.ranges.first.should eq({100_000_u64, 100_000_u64})
    end
  end

  describe "malformed frames" do
    it "refuses an unknown type" do
      malformed("1f")
      malformed("4040")
    end

    it "refuses frames that end early" do
      ["02 05", "04 01", "06 00 05 6162", "07 05 61", "0a 04 05 61", "10", "18 01 00 08 0102", "1a 010203", "1c 0a 06 05 61"].each do |bytes|
        malformed(bytes)
      end
    end

    it "refuses an empty NEW_TOKEN" do
      malformed("07 00")
    end

    it "refuses stream counts above 2^60" do
      malformed("12 d000000000000001")
      malformed("16 d000000000000001")
      decode("12 d000000000000000").as(QUIC::Frame::MaxStreams).maximum.should eq(1_u64 << 60)
    end

    it "refuses a NEW_CONNECTION_ID with a bad size or retiring more than it issues" do
      malformed("18 01 00 00 " + "00" * 16)
      malformed("18 01 00 15 " + "00" * 37)
      malformed("18 01 02 08 " + "00" * 24)
    end

    it "replaces invalid UTF-8 in a reason phrase" do
      decode("1d 00 02 ff61").as(QUIC::Frame::ConnectionClose).reason.valid_encoding?.should be_true
    end

    it "never raises anything but a transport error on random input" do
      random = Random.new(11)
      50_000.times do
        reader = QUIC::Reader.new(random.random_bytes(random.rand(1..60)))
        begin
          until reader.done?
            QUIC::Frame.decode(reader)
          end
        rescue QUIC::TransportError
        end
      end
    end

    it "encodes what it decoded to the same frame" do
      random = Random.new(13)
      checked = 0
      100_000.times do
        bytes = random.random_bytes(random.rand(1..40))
        bytes[0] = random.rand(0x1f).to_u8
        reader = QUIC::Reader.new(bytes)
        begin
          frame = QUIC::Frame.decode(reader)
        rescue QUIC::TransportError
          next
        end
        QUIC::Frame.decode(QUIC::Reader.new(frame.to_slice)).should eq(frame)
        checked += 1
      end
      checked.should be > 10_000
    end
  end
end
