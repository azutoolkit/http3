require "../spec_helper"

private def invalid(bytes : String, from_client = true)
  error = expect_raises(QUIC::TransportError) { QUIC::TransportParameters.decode(hex(bytes), from_client) }
  error.code.should eq(QUIC::TransportError::Code::TRANSPORT_PARAMETER_ERROR.value)
end

describe QUIC::TransportParameters do
  it "has the defaults of RFC 9000 when nothing is sent" do
    params = QUIC::TransportParameters.decode(Bytes.empty, from_client: true)
    params.max_idle_timeout.should eq(0)
    params.max_udp_payload_size.should eq(65_527)
    params.initial_max_data.should eq(0)
    params.initial_max_streams_bidi.should eq(0)
    params.ack_delay_exponent.should eq(3)
    params.max_ack_delay.should eq(25)
    params.active_connection_id_limit.should eq(2)
    params.disable_active_migration?.should be_false
    params.initial_source_connection_id.should be_nil
  end

  it "round trips a server's parameters" do
    params = QUIC::TransportParameters.new
    params.original_destination_connection_id = QUIC::ConnectionID.new(hex("8394c8f03e515708"))
    params.initial_source_connection_id = QUIC::ConnectionID.new(hex("f067a5502a4262b5"))
    params.retry_source_connection_id = QUIC::ConnectionID.new(hex("0102"))
    params.stateless_reset_token = hex("000102030405060708090a0b0c0d0e0f")
    params.max_idle_timeout = 30_000_u64
    params.max_udp_payload_size = 1472_u64
    params.initial_max_data = 1_048_576_u64
    params.initial_max_stream_data_bidi_local = 262_144_u64
    params.initial_max_stream_data_bidi_remote = 262_145_u64
    params.initial_max_stream_data_uni = 262_146_u64
    params.initial_max_streams_bidi = 100_u64
    params.initial_max_streams_uni = 3_u64
    params.ack_delay_exponent = 4_u64
    params.max_ack_delay = 20_u64
    params.disable_active_migration = true
    params.active_connection_id_limit = 4_u64

    decoded = QUIC::TransportParameters.decode(params.to_slice, from_client: false)
    decoded.to_slice.should eq(params.to_slice)
    decoded.original_destination_connection_id.should eq(params.original_destination_connection_id)
    decoded.retry_source_connection_id.should eq(params.retry_source_connection_id)
    decoded.stateless_reset_token.should eq(params.stateless_reset_token)
    decoded.max_idle_timeout.should eq(30_000)
    decoded.initial_max_stream_data_bidi_remote.should eq(262_145)
    decoded.initial_max_streams_uni.should eq(3)
    decoded.disable_active_migration?.should be_true
    decoded.active_connection_id_limit.should eq(4)
  end

  it "leaves out what has its default value" do
    QUIC::TransportParameters.new.to_slice.empty?.should be_true
  end

  it "reads an empty connection ID as present" do
    QUIC::TransportParameters.decode(hex("0f00"), from_client: true).initial_source_connection_id.should eq(QUIC::ConnectionID::EMPTY)
  end

  it "ignores parameters it does not know" do
    params = QUIC::TransportParameters.decode(hex("7f 1a 03 010203 04 01 09"), from_client: true)
    params.initial_max_data.should eq(9)
  end

  it "refuses a parameter sent twice, known or not" do
    invalid("04 01 09 04 01 09")
    invalid("7f1a 00 7f1a 00")
  end

  it "refuses a server's parameters from a client" do
    invalid("00 02 0102")
    invalid("02 10 " + "00" * 16)
    invalid("0d 29 " + "00" * 41)
    invalid("10 02 0102")
    QUIC::TransportParameters.decode(hex("00 02 0102"), from_client: false).original_destination_connection_id.should_not be_nil
  end

  it "refuses values out of range" do
    invalid("03 02 44af")             # max_udp_payload_size 1199
    invalid("0a 01 15")               # ack_delay_exponent 21
    invalid("0b 04 80004000")         # max_ack_delay 2^14
    invalid("0e 01 01")               # active_connection_id_limit 1
    invalid("08 08 d000000000000001") # initial_max_streams_bidi above 2^60
    invalid("0c 01 00")               # disable_active_migration with a value
    invalid("02 0f " + "00" * 15, from_client: false)
    invalid("0f 15 " + "00" * 21)
  end

  it "refuses malformed input" do
    invalid("04")
    invalid("04 05 01")
    invalid("04 02 0901") # value longer than its integer
    invalid("04 00")
  end

  it "refuses oversized input" do
    error = expect_raises(QUIC::TransportError) { QUIC::TransportParameters.decode(Bytes.new(5000), true) }
    error.code.should eq(QUIC::TransportError::Code::TRANSPORT_PARAMETER_ERROR.value)
  end

  it "never raises anything but a transport error on random input" do
    random = Random.new(3)
    50_000.times do
      begin
        QUIC::TransportParameters.decode(random.random_bytes(random.rand(0..40)), random.next_bool)
      rescue QUIC::TransportError
      end
    end
  end
end
