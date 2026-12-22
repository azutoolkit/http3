require "../spec_helper"
require "../../src/qpack"

private def decode(bytes : Bytes, max = 65_536)
  QPACK::Decoder.decode(bytes, max)
end

describe QPACK do
  it "has the static table of RFC 9204" do
    QPACK::STATIC_TABLE.size.should eq(99)
    QPACK::STATIC_TABLE[0].should eq({":authority", ""})
    QPACK::STATIC_TABLE[17].should eq({":method", "GET"})
    QPACK::STATIC_TABLE[25].should eq({":status", "200"})
    QPACK::STATIC_TABLE[52].should eq({"content-type", "text/html; charset=utf-8"})
    QPACK::STATIC_TABLE[71].should eq({":status", "500"})
    QPACK::STATIC_TABLE[98].should eq({"x-frame-options", "sameorigin"})
    QPACK::STATIC_TABLE.each { |name, _| name.should eq(name.downcase) }
  end

  it "decodes the literal field line of RFC 9204, B.1" do
    # :path: /index.html, literal with a static name reference
    decode(hex("0000 510b 2f69 6e64 6578 2e68 746d 6c")).should eq([{":path", "/index.html"}])
  end

  it "encodes with static references and literals, and decodes them back" do
    fields = [
      {":method", "GET"}, {":scheme", "https"}, {":path", "/a/b?c=d"}, {":authority", "example.com:8443"},
      {"user-agent", "spec"}, {"x-custom", "Mixed Case Value"}, {"cookie", "a=b"}, {"x-empty", ""},
      {"accept", "*/*"}, {"x-binary", "éÿ"},
    ]
    block = QPACK::Encoder.encode(fields)
    decode(block).should eq(fields)
    # :method GET is one byte: indexed, static, index 17
    block[2].should eq(0xc0 | 17)
  end

  it "encodes long values and indexes beyond the prefix" do
    fields = [{"x-frame-options", "sameorigin"}, {"x-long", "v" * 5000}, {"n" * 300, "y"}, {"x-frame-options", "other"}]
    decode(QPACK::Encoder.encode(fields)).should eq(fields)
  end

  it "marks sensitive fields as never indexed" do
    block = QPACK::Encoder.encode([{"authorization", "secret"}, {"proxy-authorization", "secret"}])
    (block[2] & 0xf0).should eq(0x70) # literal, name reference, N, static
    decode(block).should eq([{"authorization", "secret"}, {"proxy-authorization", "secret"}])
  end

  it "refuses a field section that needs a dynamic table" do
    expect_raises(QPACK::Error, /dynamic/) { decode(hex("0200 80")) }
    expect_raises(QPACK::Error, /dynamic/) { decode(hex("0000 80")) }      # indexed, dynamic
    expect_raises(QPACK::Error, /dynamic/) { decode(hex("0000 10")) }      # indexed, post-base
    expect_raises(QPACK::Error, /dynamic/) { decode(hex("0000 4001 61")) } # name reference, dynamic
    expect_raises(QPACK::Error, /dynamic/) { decode(hex("0000 0001 61")) } # name reference, post-base
  end

  it "refuses a static index that does not exist" do
    expect_raises(QPACK::Error, /index/) { decode(hex("0000 ff24")) } # 99
    decode(hex("0000 ff23")).should eq([{"x-frame-options", "sameorigin"}])
  end

  it "refuses truncated sections" do
    expect_raises(QPACK::Error) { decode(hex("00")) }
    expect_raises(QPACK::Error) { decode(Bytes.empty) }
    expect_raises(QPACK::Error) { decode(hex("0000 51")) }
    expect_raises(QPACK::Error) { decode(hex("0000 510b 2f69")) }
    expect_raises(QPACK::Error) { decode(hex("0000 2361")) }
    expect_raises(QPACK::Error) { decode(hex("0000 ff")) }
  end

  it "refuses integers that do not end or do not fit" do
    expect_raises(QPACK::Error, /integer/) { decode(hex("0000 ff ffffffffffffffffffff 01")) }
    expect_raises(QPACK::Error, /integer/) { decode(hex("0000 517f ffffffffffffffff7f")) }
  end

  it "refuses invalid Huffman strings" do
    # EOS inside the string, and padding of more than 7 bits
    expect_raises(QPACK::Error) { decode(hex("0000 5184 ffffffff")) }
    expect_raises(QPACK::Error) { decode(hex("0000 5182 1fff")) }
  end

  it "limits the size of what it decodes" do
    fields = [{"x-a", "1234567890"}, {"x-b", "1234567890"}]
    block = QPACK::Encoder.encode(fields)
    size = fields.sum { |name, value| name.bytesize + value.bytesize + 32 }
    decode(block, size).should eq(fields)
    expect_raises(QPACK::TooLarge) { decode(block, size - 1) }
  end

  it "does not decode a string larger than the limit" do
    block = QPACK::Encoder.encode([{"x-a", "ÿ" * 4000}])
    expect_raises(QPACK::TooLarge) { decode(block, 1000) }
    block = QPACK::Encoder.encode([{"x-a", "e" * 40_000}]) # Huffman
    expect_raises(QPACK::TooLarge) { decode(block, 1000) }
  end

  it "survives random input" do
    20_000.times do
      block = Random::Secure.random_bytes(Random.rand(0..64))
      block[0] = 0_u8 if block.size > 0 && Random.rand(4) > 0
      begin
        decode(block, 4096)
      rescue QPACK::Error
      end
    end
  end
end
