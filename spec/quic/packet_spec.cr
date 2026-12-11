require "../spec_helper"

private def long_packet(type, dcid, scid, token = Bytes.empty, payload = 40) : Bytes
  io = IO::Memory.new
  QUIC::Packet.write_long(io, type, dcid, scid, 2, token)
  QUIC::VarInt.write(io, 2 + payload)
  QUIC::Packet.write_number(io, 1_u64, 2)
  io.write(Bytes.new(payload))
  io.to_slice
end

describe QUIC::Packet do
  dcid = QUIC::ConnectionID.new(hex("0102030405060708"))
  scid = QUIC::ConnectionID.new(hex("a1a2a3a4"))

  describe ".decode_number" do
    it "follows the example of RFC 9000, appendix A.3" do
      QUIC::Packet.decode_number(0xa82f30ea_u64, 0x9b32_u64, 16).should eq(0xa82f9b32_u64)
    end

    it "takes the number as is for the first packet" do
      QUIC::Packet.decode_number(nil, 0_u64, 8).should eq(0)
      QUIC::Packet.decode_number(nil, 5_u64, 8).should eq(5)
    end

    it "wraps forward and backward" do
      QUIC::Packet.decode_number(0xff_u64, 0x01_u64, 8).should eq(0x101)
      QUIC::Packet.decode_number(0x101_u64, 0xfe_u64, 8).should eq(0xfe)
      QUIC::Packet.decode_number(2_u64, 0xff_u64, 8).should eq(0xff)
    end

    it "goes forward when the candidate is exactly half a window behind" do
      QUIC::Packet.decode_number(0x17f_u64, 0x00_u64, 8).should eq(0x200)
      QUIC::Packet.decode_number(0x17e_u64, 0x00_u64, 8).should eq(0x100)
    end

    it "never goes past 2^62 - 1" do
      largest = (1_u64 << 62) - 2
      QUIC::Packet.decode_number(largest, 0xff_u64, 8).should eq((1_u64 << 62) - 1)
      QUIC::Packet.decode_number(largest, 0x00_u64, 8).should be < (1_u64 << 62)
    end
  end

  describe ".number_size" do
    it "follows the examples of RFC 9000, appendix A.2" do
      QUIC::Packet.number_size(0xac5c02_u64, 0xabe8b3_u64).should eq(2)
      QUIC::Packet.number_size(0xace8fe_u64, 0xabe8b3_u64).should eq(3)
    end

    it "counts from zero when nothing was acknowledged" do
      QUIC::Packet.number_size(0_u64, nil).should eq(1)
      QUIC::Packet.number_size(0x7f_u64, nil).should eq(2)
      QUIC::Packet.number_size(0x7fff_ffff_u64, nil).should eq(4)
    end

    it "round trips with decode_number" do
      random = Random.new(42)
      1000.times do
        acked = random.rand(1_u64 << 40)
        number = acked + 1 + random.rand(1_u64 << random.rand(1..30))
        size = QUIC::Packet.number_size(number, acked)
        truncated = number & ((1_u64 << (8 * size)) - 1)
        # the receiver has seen anything between what it acknowledged and the packet before
        largest = acked + random.rand(number - acked)
        QUIC::Packet.decode_number(largest, truncated, 8 * size).should eq(number)
      end
    end
  end

  describe ".parse" do
    it "reads an Initial packet with a token" do
      header = QUIC::Packet.parse(long_packet(QUIC::Packet::Type::Initial, dcid, scid, token: "tok".to_slice), 8)
      header.type.should eq(QUIC::Packet::Type::Initial)
      header.version.should eq(QUIC::VERSION_1)
      header.dcid.should eq(dcid)
      header.scid.should eq(scid)
      header.token.should eq("tok".to_slice)
      header.pn_offset.should eq(1 + 4 + 9 + 5 + 4 + 1)
      header.size.should eq(header.pn_offset + 42)
    end

    it "reads a Handshake packet and leaves what follows it in the datagram" do
      first = long_packet(QUIC::Packet::Type::Handshake, dcid, scid)
      datagram = Bytes.new(first.size + 30)
      first.copy_to(datagram)
      header = QUIC::Packet.parse(datagram, 8)
      header.type.should eq(QUIC::Packet::Type::Handshake)
      header.size.should eq(first.size)
    end

    it "reads a short header packet with the connection ID size it is told" do
      io = IO::Memory.new
      QUIC::Packet.write_short(io, dcid, 1)
      io.write(Bytes.new(30))
      header = QUIC::Packet.parse(io.to_slice, 8)
      header.type.should eq(QUIC::Packet::Type::OneRTT)
      header.dcid.should eq(dcid)
      header.pn_offset.should eq(9)
      header.size.should eq(39)
    end

    it "reports a version it does not speak, with the connection IDs" do
      packet = long_packet(QUIC::Packet::Type::Initial, dcid, scid)
      packet[1] = 0x1a
      header = QUIC::Packet.parse(packet, 8)
      header.type.should eq(QUIC::Packet::Type::Unsupported)
      header.dcid.should eq(dcid)
      header.scid.should eq(scid)
    end

    it "reads a Version Negotiation packet" do
      header = QUIC::Packet.parse(QUIC::Packet.version_negotiation(dcid, scid, [1_u32, 0x6b3343cf_u32]), 8)
      header.type.should eq(QUIC::Packet::Type::VersionNegotiation)
      header.dcid.should eq(scid)
      header.scid.should eq(dcid)
      header.versions.should eq([1_u32, 0x6b3343cf_u32])
    end

    it "refuses a connection ID longer than 20 bytes" do
      packet = hex("c0 00000001 15") + Bytes.new(60)
      expect_raises(QUIC::DecodeError) { QUIC::Packet.parse(packet, 8) }
    end

    it "refuses a length that goes past the datagram" do
      packet = long_packet(QUIC::Packet::Type::Handshake, dcid, scid)
      expect_raises(QUIC::DecodeError) { QUIC::Packet.parse(packet[0, packet.size - 1], 8) }
    end

    it "refuses a packet too short to hold a header protection sample" do
      expect_raises(QUIC::DecodeError) { QUIC::Packet.parse(long_packet(QUIC::Packet::Type::Handshake, dcid, scid, payload: 10), 8) }
      expect_raises(QUIC::DecodeError) { QUIC::Packet.parse(hex("40") + Bytes.new(20), 8) }
    end

    it "refuses a short header without the fixed bit" do
      expect_raises(QUIC::DecodeError) { QUIC::Packet.parse(Bytes.new(40), 8) }
    end

    it "refuses an empty or cut datagram" do
      expect_raises(QUIC::DecodeError) { QUIC::Packet.parse(Bytes.empty, 8) }
      packet = long_packet(QUIC::Packet::Type::Initial, dcid, scid)
      (1...20).each do |size|
        expect_raises(QUIC::DecodeError) { QUIC::Packet.parse(packet[0, size], 8) }
      end
    end

    it "never raises anything but DecodeError on random input" do
      random = Random.new(7)
      20_000.times do
        bytes = random.random_bytes(random.rand(0..80))
        begin
          header = QUIC::Packet.parse(bytes, random.rand(0..20))
          header.size.should be <= bytes.size
        rescue QUIC::DecodeError
        end
      end
    end
  end
end
