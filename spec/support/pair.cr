require "./tls"

# A client and a server connection joined by a link the spec controls: what
# is lost, repeated, altered or held back, and what time it is.
class Pair
  getter client : QUIC::Connection
  getter! server : QUIC::Connection
  property now : Time::Instant
  # Decides what happens to a datagram: the datagrams to deliver in its place.
  property filter : Proc(Bytes, Bool, Array(Bytes))?
  getter client_sent = 0
  getter server_sent = 0
  getter client_bytes = 0_u64
  getter server_bytes = 0_u64
  getter config : QUIC::Config
  # Where the server sees the client, if anywhere. What the server sends
  # elsewhere is counted, and lost.
  property client_address : Socket::IPAddress?
  getter astray = 0
  property server_options : NamedTuple(address_validated: Bool) = {address_validated: false}

  def initialize(@config = QUIC::Config.new, client_config : QUIC::Config? = nil, alpn = "h3", @server_context = TestTLS.server_context)
    @now = Time.instant
    @client = QUIC::Connection.client(client_config || @config, TestTLS.client_context, "localhost", alpn, @now)
  end

  def self.connected(config = QUIC::Config.new, client_config : QUIC::Config? = nil) : Pair
    pair = new(config, client_config)
    pair.run_until { pair.client.handshake_confirmed? && pair.server.handshake_confirmed? }
    pair
  end

  private def deliver(datagram : Bytes, to_server : Bool) : Nil
    datagrams = (filter = @filter) ? filter.call(datagram, to_server) : [datagram]
    datagrams.each do |bytes|
      if to_server
        accept(bytes) unless @server
        @server.try(&.receive(bytes.dup, @now, @client_address))
      else
        @client.receive(bytes.dup, @now)
      end
    end
  end

  private def accept(datagram : Bytes) : Nil
    header = QUIC::Packet.parse(datagram, QUIC::Connection::LOCAL_CID_SIZE)
    return unless header.type.initial?
    @server = QUIC::Connection.server(@config, @server_context, @now,
      scid: QUIC::ConnectionID.random(QUIC::Connection::LOCAL_CID_SIZE), dcid: header.scid, initial_dcid: header.dcid,
      address_validated: @server_options[:address_validated])
    server.remote_address = @client_address
  rescue QUIC::DecodeError
  end

  # Carries datagrams both ways until neither side has any to send.
  # Returns whether any was sent.
  def flush(limit = 100_000) : Bool
    any = false
    limit.times do
      moved = false
      while datagram = @client.transmit(@now)
        @client_sent += 1
        @client_bytes += datagram.size
        moved = true
        deliver(datagram, to_server: true)
      end
      if server = @server
        while datagram = server.transmit(@now)
          @server_sent += 1
          @server_bytes += datagram.size
          moved = true
          if server.destination == @client_address
            deliver(datagram, to_server: false)
          else
            @astray += datagram.size
          end
        end
      end
      return any unless moved
      any = true
    end
    raise "the connections never stop sending"
  end

  # Jumps to the next timer of either side and fires it. False when neither
  # has one.
  def advance : Bool
    timeouts = [@client.timeout(@now), @server.try(&.timeout(@now))].compact
    return false if timeouts.empty?
    @now = Math.max(@now, timeouts.min)
    @client.handle_timeout(@now)
    @server.try(&.handle_timeout(@now))
    true
  end

  # Lets time pass by *span*, firing the timers on the way.
  def pass(span : Time::Span) : Nil
    target = @now + span
    loop do
      flush
      timeouts = [@client.timeout(@now), @server.try(&.timeout(@now))].compact
      break if timeouts.empty? || timeouts.min > target
      advance
    end
    @now = target
    flush
  end

  def run_until(rounds = 10_000, & : -> Bool) : Nil
    rounds.times do
      flush
      return if yield
      # what the block wrote or read may be all that was waited for
      next if flush
      raise "nothing left to wait for" unless advance
    end
    raise "the condition never held"
  end
end

def read_all(stream : QUIC::Stream) : Bytes
  io = IO::Memory.new
  buffer = Bytes.new(16_384)
  while (count = stream.read_available(buffer)) && count > 0
    io.write(buffer[0, count])
  end
  io.to_slice
end

class QUIC::Connection
  # Sends *frame* as it is in the next 1-RTT packet: for specs that need a
  # peer that breaks the rules.
  def inject(frame : QUIC::Frame) : Nil
    synchronize { @control << frame }
  end

  # Stops using a connection ID of the peer and tells it.
  def retire(sequence : UInt64) : Nil
    synchronize do
      @peer_cids.reject! { |(known, _, _)| known == sequence }
      @control << QUIC::Frame::RetireConnectionID.new(sequence)
    end
  end

  def blocked_streams : Int32
    @blocked.size
  end

  def open_streams : Int32
    @streams.size
  end

  # Updates the keys whether the protocol allows it or not.
  def force_key_update : Nil
    synchronize { update_keys(nil) }
  end

  def key_phase : Bool
    @key_phase
  end
end

# Pumps *data* from one stream to the other end until it all arrived.
def transfer(pair : Pair, from : QUIC::Stream, to : QUIC::Stream, data : Bytes) : Bytes
  received = IO::Memory.new
  offset = 0
  pair.run_until(100_000) do
    offset += from.write_available(data + offset) if offset < data.size
    from.close_write if offset == data.size && !from.closed?
    received.write(read_all(to))
    received.pos >= data.size && to.read_available(Bytes.new(1)) == 0
  end
  received.to_slice
end
