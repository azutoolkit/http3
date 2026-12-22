require "../spec_helper"

private def taken(buffer, max = 1000, limit = UInt64::MAX)
  chunk = buffer.take(max, limit) || return nil
  {chunk[0].to_i, String.new(chunk[1]), chunk[2]}
end

describe QUIC::SendBuffer do
  it "hands out what was written, in order, in pieces" do
    buffer = QUIC::SendBuffer.new
    buffer.write("hello world".to_slice)
    taken(buffer, 5).should eq({0, "hello", false})
    taken(buffer, 100).should eq({5, " world", false})
    taken(buffer).should be_nil
    buffer.pending?.should be_false
  end

  it "sends the end with the last bytes, or alone" do
    buffer = QUIC::SendBuffer.new
    buffer.write("abc".to_slice)
    buffer.finish
    taken(buffer, 2).should eq({0, "ab", false})
    taken(buffer, 2).should eq({2, "c", true})
    taken(buffer).should be_nil

    empty = QUIC::SendBuffer.new
    empty.finish
    empty.pending?.should be_true
    taken(empty).should eq({0, "", true})
    taken(empty).should be_nil
  end

  it "refuses a write after the end" do
    buffer = QUIC::SendBuffer.new
    buffer.finish
    expect_raises(ArgumentError) { buffer.write("a".to_slice) }
  end

  it "stops new data at the flow control limit" do
    buffer = QUIC::SendBuffer.new
    buffer.write("0123456789".to_slice)
    taken(buffer, 100, limit: 4_u64).should eq({0, "0123", false})
    taken(buffer, 100, limit: 4_u64).should be_nil
    buffer.pending?(4_u64).should be_false
    buffer.blocked?(4_u64).should be_true
    taken(buffer, 100, limit: 6_u64).should eq({4, "45", false})
    buffer.blocked?(10_u64).should be_false
  end

  it "sends lost data again whatever the limit" do
    buffer = QUIC::SendBuffer.new
    buffer.write("0123456789".to_slice)
    taken(buffer, 100, limit: 6_u64).should eq({0, "012345", false})
    buffer.lost(2_u64, 3, false)
    buffer.pending?(0_u64).should be_true
    taken(buffer, 100, limit: 0_u64).should eq({2, "234", false})
    taken(buffer, 100, limit: 6_u64).should be_nil
  end

  it "frees what was acknowledged from the start" do
    buffer = QUIC::SendBuffer.new
    buffer.write("0123456789".to_slice)
    taken(buffer, 100)
    buffer.acked(4_u64, 3, false)
    buffer.base.should eq(0)
    buffer.buffered.should eq(10)
    buffer.acked(0_u64, 4, false)
    buffer.base.should eq(7)
    buffer.buffered.should eq(3)
    buffer.acked(0_u64, 100, false)
    buffer.flushed?.should be_true
  end

  it "does not send again what was acknowledged since" do
    buffer = QUIC::SendBuffer.new
    buffer.write("0123456789".to_slice)
    taken(buffer, 100)
    buffer.acked(3_u64, 4, false)
    buffer.lost(0_u64, 10, false)
    taken(buffer).should eq({0, "012", false})
    taken(buffer).should eq({7, "789", false})
    taken(buffer).should be_nil
  end

  it "sends the end again when it was lost, until it is acknowledged" do
    buffer = QUIC::SendBuffer.new
    buffer.write("ab".to_slice)
    buffer.finish
    taken(buffer).should eq({0, "ab", true})
    buffer.acked(0_u64, 2, false)
    buffer.complete?.should be_false
    buffer.lost(0_u64, 2, true)
    taken(buffer).should eq({2, "", true})
    buffer.acked(2_u64, 0, true)
    buffer.complete?.should be_true
    buffer.lost(2_u64, 0, true)
    taken(buffer).should be_nil
  end

  it "delivers every byte once acknowledged, under random loss" do
    random = Random.new(9)
    100.times do
      buffer = QUIC::SendBuffer.new
      message = random.random_bytes(random.rand(1..5000))
      received = Bytes.new(message.size)
      got = QUIC::RangeSet.new
      fin = false
      written = 0

      10_000.times do
        break if buffer.complete?
        if written < message.size
          size = Math.min(random.rand(1..700), message.size - written)
          buffer.write(message[written, size])
          written += size
          buffer.finish if written == message.size
        end
        chunk = buffer.take(random.rand(1..300)) || next
        offset, data, end_of_stream = chunk
        data = data.dup
        if random.rand(4) == 0
          buffer.lost(offset, data.size, end_of_stream)
        else
          data.copy_to(received + offset.to_i)
          got.add(offset, offset + data.size)
          fin ||= end_of_stream
          buffer.acked(offset, data.size, end_of_stream)
        end
      end

      buffer.complete?.should be_true
      fin.should be_true
      got.covers?(0_u64, message.size.to_u64).should be_true
      received.should eq(message)
    end
  end
end

private def read_all(buffer) : String
  slice = Bytes.new(buffer.available)
  buffer.read(slice)
  String.new(slice)
end

describe QUIC::RecvBuffer do
  it "gives data in order" do
    buffer = QUIC::RecvBuffer.new
    buffer.receive(0_u64, "hello ".to_slice)
    buffer.receive(6_u64, "world".to_slice, fin: true)
    buffer.available.should eq(11)
    buffer.finished?.should be_false
    read_all(buffer).should eq("hello world")
    buffer.finished?.should be_true
  end

  it "waits for a hole to be filled" do
    buffer = QUIC::RecvBuffer.new
    buffer.receive(6_u64, "world".to_slice)
    buffer.available.should eq(0)
    buffer.buffered.should eq(5)
    buffer.receive(0_u64, "hello ".to_slice)
    read_all(buffer).should eq("hello world")
  end

  it "takes duplicates and overlaps once" do
    buffer = QUIC::RecvBuffer.new
    buffer.receive(2_u64, "cd".to_slice)
    buffer.receive(6_u64, "gh".to_slice)
    buffer.receive(0_u64, "abcdefghij".to_slice)
    buffer.receive(1_u64, "bc".to_slice)
    buffer.buffered.should eq(10)
    read_all(buffer).should eq("abcdefghij")
    buffer.receive(3_u64, "defghijk".to_slice)
    read_all(buffer).should eq("k")
    buffer.buffered.should eq(0)
  end

  it "reads in pieces" do
    buffer = QUIC::RecvBuffer.new
    buffer.receive(0_u64, "abcdef".to_slice)
    slice = Bytes.new(4)
    buffer.read(slice).should eq(4)
    String.new(slice).should eq("abcd")
    buffer.read(slice).should eq(2)
    buffer.read(slice).should eq(0)
    buffer.read_offset.should eq(6)
  end

  it "does not keep the caller's bytes" do
    buffer = QUIC::RecvBuffer.new
    data = "abc".to_slice.dup
    buffer.receive(0_u64, data)
    data.fill(0_u8)
    read_all(buffer).should eq("abc")
  end

  it "refuses data past the end, and an end that moves" do
    buffer = QUIC::RecvBuffer.new
    buffer.receive(0_u64, "abc".to_slice, fin: true)
    expect_raises(QUIC::TransportError) { buffer.receive(3_u64, "d".to_slice) }
    expect_raises(QUIC::TransportError) { buffer.receive(0_u64, "ab".to_slice, fin: true) }
    buffer.receive(0_u64, "abc".to_slice, fin: true)

    late = QUIC::RecvBuffer.new
    late.receive(5_u64, "f".to_slice)
    error = expect_raises(QUIC::TransportError) { late.receive(0_u64, "abc".to_slice, fin: true) }
    error.code.should eq(QUIC::TransportError::Code::FINAL_SIZE_ERROR.value)
  end

  it "drops what was not read on a reset, and checks the final size" do
    buffer = QUIC::RecvBuffer.new
    buffer.receive(0_u64, "abc".to_slice)
    expect_raises(QUIC::TransportError) { buffer.reset(2_u64) }
    buffer.reset(10_u64)
    buffer.buffered.should eq(0)
    buffer.final_size.should eq(10)
    expect_raises(QUIC::TransportError) { buffer.reset(11_u64) }
  end

  it "refuses data in too many pieces" do
    buffer = QUIC::RecvBuffer.new
    error = expect_raises(QUIC::TransportError) do
      (QUIC::RecvBuffer::MAX_GAPS + 2).times { |i| buffer.receive((i * 2 + 1).to_u64, "x".to_slice) }
    end
    error.code.should eq(QUIC::TransportError::Code::PROTOCOL_VIOLATION.value)
  end

  it "rebuilds a message from random, repeated, overlapping pieces" do
    random = Random.new(21)
    200.times do
      message = random.random_bytes(random.rand(1..3000))
      buffer = QUIC::RecvBuffer.new
      output = IO::Memory.new
      covered = QUIC::RangeSet.new

      until buffer.finished?
        offset = random.rand(message.size)
        size = Math.min(random.rand(0..200), message.size - offset)
        # most of the time, send what is missing first
        offset = buffer.read_offset.to_i if random.rand(3) == 0
        size = Math.min(size, message.size - offset)
        buffer.receive(offset.to_u64, message[offset, size], fin: offset + size == message.size && random.next_bool)
        covered.add(offset.to_u64, (offset + size).to_u64)
        buffer.buffered.should be <= message.size

        slice = Bytes.new(random.rand(1..500))
        output.write(slice[0, buffer.read(slice)])
      end

      output.to_slice.should eq(message)
    end
  end
end
