require "../spec_helper"

# RFC 9001, appendix A: the client's first destination connection ID is 8394c8f03e515708.
private DCID = QUIC::ConnectionID.new(hex("8394c8f03e515708"))

private CLIENT_HELLO = hex(<<-HEX)
  060040f1010000ed0303ebf8fa56f12939b9584a3896472ec40bb863cfd3e868
  04fe3a47f06a2b69484c00000413011302010000c000000010000e00000b6578
  616d706c652e636f6dff01000100000a00080006001d00170018001000070005
  04616c706e000500050100000000003300260024001d00209370b2c9caa47fba
  baf4559fedba753de171fa71f50f1ce15d43e994ec74d748002b000302030400
  0d0010000e0403050306030203080408050806002d00020101001c0002400100
  3900320408ffffffffffffffff05048000ffff07048000ffff08011001048000
  75300901100f088394c8f03e51570806048000ffff
  HEX

private SERVER_HELLO = hex(<<-HEX)
  02000000000600405a020000560303eefce7f7b37ba1d1632e96677825ddf739
  88cfc79825df566dc5430b9a045a1200130100002e00330024001d00209d3c94
  0d89690b84d08a60993c144eca684d1081287c834d5311bcf32bb9da1a002b00
  020304
  HEX

describe QUIC::Crypto do
  describe "HKDF" do
    # RFC 5869, appendix A.1
    it "extracts and expands" do
      prk = QUIC::Crypto::HKDF.extract(OpenSSL::Algorithm::SHA256, hex("000102030405060708090a0b0c"), hex("0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b"))
      prk.hexstring.should eq("077709362c2e32df0ddc3f0dc47bba6390b6c73bb50f9c3122ec844ad7c2b3e5")
      okm = QUIC::Crypto::HKDF.expand(OpenSSL::Algorithm::SHA256, prk, hex("f0f1f2f3f4f5f6f7f8f9"), 42)
      okm.hexstring.should eq("3cb25f25faacd57a90434f64d0362f2a2d2d0a90cf1a5a4c5db02d56ecc4c5bf34007208d5b887185865")
    end
  end

  describe "Initial keys (RFC 9001, A.1)" do
    keys = QUIC::Crypto.initial_keys(DCID)

    it "derives the client's" do
      keys.client.secret.hexstring.should eq("c00cf151ca5be075ed0ebfb5c80323c42d6b7db67881289af4008f1f6c357aea")
      keys.client.key.hexstring.should eq("1f369613dd76d5467730efcbe3b1a22d")
      keys.client.iv.hexstring.should eq("fa044b2f42a3fd3b46fb255c")
      keys.client.header_key.hexstring.should eq("9f50449e04a0e810283a1e9933adedd2")
    end

    it "derives the server's" do
      keys.server.secret.hexstring.should eq("3c199828fd139efd216c155ad844cc81fb82fa8d7446fa7d78be803acdda951b")
      keys.server.key.hexstring.should eq("cf3a5331653c364c88f0f379b6067e37")
      keys.server.iv.hexstring.should eq("0ac1493ca1905853b0bba03e")
      keys.server.header_key.hexstring.should eq("c206b8d9b9f0f37644430b490eeaa314")
    end
  end

  describe "client Initial (RFC 9001, A.2)" do
    keys = QUIC::Crypto.initial_keys(DCID)
    header = hex("c300000001088394c8f03e5157080000449e00000002")

    it "computes the header protection mask" do
      keys.client.header_mask(hex("d1b1c98dd7689fb8ec11d242b123dc9b")).to_slice.hexstring.should eq("437b9aec36")
    end

    it "protects the packet" do
      payload = Bytes.new(1162)
      CLIENT_HELLO.copy_to(payload)
      packet = QUIC::Packet.protect(keys.client, header, 2_u64, 4, payload)

      packet.size.should eq(1200)
      packet[0, 38].hexstring.should eq("c000000001088394c8f03e5157080000449e7b9aec34d1b1c98dd7689fb8ec11d242b123dc9b")
      packet[-16..].hexstring.should eq("e221af44860018ab0856972e194cd934")
    end

    it "removes the protection" do
      payload = Bytes.new(1162)
      CLIENT_HELLO.copy_to(payload)
      packet = QUIC::Packet.protect(keys.client, header, 2_u64, 4, payload)

      parsed = QUIC::Packet.parse(packet, 8)
      parsed.type.should eq(QUIC::Packet::Type::Initial)
      parsed.dcid.should eq(DCID)
      parsed.scid.empty?.should be_true
      parsed.token.empty?.should be_true
      parsed.pn_offset.should eq(18)
      parsed.size.should eq(1200)

      opened = QUIC::Packet.unprotect(keys.client, packet, parsed, nil).not_nil!
      opened.number.should eq(2)
      opened.number_size.should eq(4)
      opened.first_byte.should eq(0xc3)
      opened.payload.should eq(payload)
    end

    it "refuses a packet that was altered" do
      packet = QUIC::Packet.protect(keys.client, header, 2_u64, 4, Bytes.new(1162))
      packet[600] ^= 1
      QUIC::Packet.unprotect(keys.client, packet, QUIC::Packet.parse(packet, 8), nil).should be_nil
    end

    it "refuses a packet opened with the other side's keys" do
      packet = QUIC::Packet.protect(keys.client, header, 2_u64, 4, Bytes.new(1162))
      QUIC::Packet.unprotect(keys.server, packet, QUIC::Packet.parse(packet, 8), nil).should be_nil
    end
  end

  describe "server Initial (RFC 9001, A.3)" do
    it "protects the packet" do
      keys = QUIC::Crypto.initial_keys(DCID)
      packet = QUIC::Packet.protect(keys.server, hex("c1000000010008f067a5502a4262b50040750001"), 1_u64, 2, SERVER_HELLO)
      packet.hexstring.should eq(<<-HEX.gsub(/\s/, ""))
        cf000000010008f067a5502a4262b5004075c0d95a482cd0991cd25b0aac406a
        5816b6394100f37a1c69797554780bb38cc5a99f5ede4cf73c3ec2493a1839b3
        dbcba3f6ea46c5b7684df3548e7ddeb9c3bf9c73cc3f3bded74b562bfb19fb84
        022f8ef4cdd93795d77d06edbb7aaf2f58891850abbdca3d20398c276456cbc4
        2158407dd074ee
        HEX
    end
  end

  describe "Retry (RFC 9001, A.4)" do
    it "computes the integrity tag" do
      tag = QUIC::Crypto.retry_tag(DCID, hex("ff000000010008f067a5502a4262b5746f6b656e"))
      tag.hexstring.should eq("04a265ba2eff4d829058fb3f0f2496ba")
    end
  end

  describe "ChaCha20-Poly1305 short header packet (RFC 9001, A.5)" do
    secret = hex("9ac312a7f877468ebe69422748ad00a15443f18203a07d6060f688f30f21632b")
    keys = QUIC::Crypto::Keys.new(QUIC::Crypto::Suite::ChaCha20Poly1305, secret)

    it "derives the keys" do
      keys.key.hexstring.should eq("c6d98ff3441c3fe1b2182094f69caa2ed4b716b65488960a7a984979fb23e1c8")
      keys.iv.hexstring.should eq("e0459b3474bdd0e44a41c144")
      keys.header_key.hexstring.should eq("25a282b9e82f06f21f488917a4fc8f1b73573685608597d0efcb076b0ab7a7a4")
      keys.next.secret.hexstring.should eq("1223504755036d556342ee9361d253421a826c9ecdf3c7148684b36b714881f9")
    end

    it "protects and opens the packet" do
      packet = QUIC::Packet.protect(keys, hex("4200bff4"), 654_360_564_u64, 3, hex("01"))
      packet.hexstring.should eq("4cfe4189655e5cd55c41f69080575d7999c25a5bfb")

      parsed = QUIC::Packet.parse(packet, 0)
      parsed.type.should eq(QUIC::Packet::Type::OneRTT)
      opened = QUIC::Packet.unprotect(keys, packet, parsed, 654_360_563_u64).not_nil!
      opened.number.should eq(654_360_564)
      opened.payload.hexstring.should eq("01")
    end
  end

  describe "key update" do
    it "keeps the header protection key and changes the others" do
      keys = QUIC::Crypto.initial_keys(DCID).client
      updated = keys.next
      updated.header_key.should eq(keys.header_key)
      updated.key.should_not eq(keys.key)
      updated.iv.should_not eq(keys.iv)

      packet = QUIC::Packet.protect(updated, hex("42000007"), 7_u64, 3, hex("01"))
      header = QUIC::Packet.parse(packet.dup, 0)
      QUIC::Packet.unprotect(updated, packet.dup, header, 6_u64).not_nil!.number.should eq(7)
      QUIC::Packet.unprotect(keys, packet.dup, header, 6_u64).should be_nil
    end
  end

  describe "AES-256-GCM" do
    it "protects and opens" do
      keys = QUIC::Crypto::Keys.new(QUIC::Crypto::Suite::AES256GCM, Random::Secure.random_bytes(48))
      keys.key.size.should eq(32)
      packet = QUIC::Packet.protect(keys, hex("4300000005"), 5_u64, 4, "hello".to_slice)
      QUIC::Packet.unprotect(keys, packet, QUIC::Packet.parse(packet, 0), 4_u64).not_nil!.payload.should eq("hello".to_slice)
    end
  end
end
