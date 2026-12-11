require "../spec_helper"

describe QUIC::VarInt do
  # RFC 9000, appendix A.1
  {
    "c2197c5eff14e88c" => 151_288_809_941_952_652_u64,
    "9d7f3e7d"         => 494_878_333_u64,
    "7bbd"             => 15_293_u64,
    "25"               => 37_u64,
    "4025"             => 37_u64,
  }.each do |encoded, value|
    it "reads #{encoded} as #{value}" do
      QUIC::Reader.new(hex(encoded)).read_varint.should eq(value)
    end
  end

  it "writes in the fewest bytes" do
    {0_u64 => "00", 63_u64 => "3f", 64_u64 => "4040", 15_293_u64 => "7bbd", 16_383_u64 => "7fff", 16_384_u64 => "80004000",
     494_878_333_u64 => "9d7f3e7d", 1_073_741_824_u64 => "c000000040000000", QUIC::VarInt::MAX => "ffffffffffffffff"}.each do |value, encoded|
      io = IO::Memory.new
      QUIC::VarInt.write(io, value)
      io.to_slice.hexstring.should eq(encoded)
      QUIC::VarInt.size(value).should eq(encoded.size // 2)
    end
  end

  it "writes in a given size" do
    io = IO::Memory.new
    QUIC::VarInt.write(io, 37, size: 2)
    io.to_slice.hexstring.should eq("4025")
    expect_raises(ArgumentError) { QUIC::VarInt.write(IO::Memory.new, 16_384, size: 2) }
  end

  it "refuses what does not fit 62 bits" do
    expect_raises(ArgumentError) { QUIC::VarInt.write(IO::Memory.new, QUIC::VarInt::MAX + 1) }
    expect_raises(ArgumentError) { QUIC::VarInt.size(-1) }
  end

  it "fails on input that ends early" do
    expect_raises(QUIC::DecodeError) { QUIC::Reader.new(hex("c2197c")).read_varint }
    expect_raises(QUIC::DecodeError) { QUIC::Reader.new(Bytes.empty).read_varint }
  end

  it "refuses a length larger than what is left" do
    expect_raises(QUIC::DecodeError) { QUIC::Reader.new(hex("05 0102")).read_length }
    QUIC::Reader.new(hex("02 0102")).read_length.should eq(2)
  end
end
