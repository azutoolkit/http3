require "../spec_helper"

private def with_sockets(&)
  sender = UDPSocket.new
  sender.bind("127.0.0.1", 0)
  receivers = Array.new(2) do
    UDPSocket.new.tap do |socket|
      socket.bind("127.0.0.1", 0)
      socket.read_timeout = 300.milliseconds
    end
  end
  yield sender, receivers[0], receivers[1]
ensure
  sender.try(&.close)
  receivers.try(&.each(&.close))
end

# What came, in order: the sizes, and the byte each datagram is made of.
private def received(socket : UDPSocket) : Array({Int32, UInt8})
  result = [] of {Int32, UInt8}
  buffer = Bytes.new(65_536)
  loop do
    size, _ = socket.receive(buffer)
    buffer[0, size].all? { |byte| byte == buffer[0] }.should be_true
    result << {size, buffer[0]}
  end
rescue IO::TimeoutError
  result || [] of {Int32, UInt8}
end

describe QUIC::Batch do
  {true, false}.each do |grouping|
    it "sends every datagram as it is, in order, #{grouping ? "grouped" : "one by one"}" do
      with_sockets do |sender, first, second|
        batch = QUIC::Batch.new(sender, grouping && QUIC::Batch.grouping?(sender))
        sent = {first => [] of {Int32, UInt8}, second => [] of {Int32, UInt8}}
        # runs of one size, a smaller end, a larger one after, another address
        sizes = [1200] * 40 + [1200, 1200, 300, 1200, 50, 50, 1200, 1200] + [700] * 3
        sizes.each_with_index do |size, i|
          to = i.in?(43..45) ? second : first
          batch.add(Bytes.new(size, i.to_u8), to.local_address)
          sent[to] << {size, i.to_u8}
        end
        batch.flush
        batch.flush
        received(first).should eq(sent[first])
        received(second).should eq(sent[second])
      end
    end
  end

  it "holds nothing back where there are no groups" do
    with_sockets do |sender, receiver, _|
      batch = QUIC::Batch.new(sender, false)
      batch.add(Bytes.new(1200), receiver.local_address)
      received(receiver).size.should eq(1)
    end
  end

  it "takes a send that fails" do
    with_sockets do |sender, receiver, _|
      batch = QUIC::Batch.new(sender, QUIC::Batch.grouping?(sender))
      3.times { batch.add(Bytes.new(1200), receiver.local_address) }
      sender.close
      batch.flush
    end
  end
end
