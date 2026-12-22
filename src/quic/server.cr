require "./endpoint"

module QUIC
  # A QUIC server on a UDP socket: finds the connection each datagram
  # belongs to, starts one for a client's first packet, and answers what
  # belongs to none (RFC 9000, sections 5.2, 6, 8.1 and 10.3).
  class Server
    # When clients must prove they receive at the address they send from,
    # with a Retry packet, before the server keeps anything for them.
    enum Retry
      Never
      # Once `retry_threshold` handshakes are in progress: the cost of a
      # round trip is paid only when the server may be under attack.
      UnderLoad
      Always
    end

    getter config : Config
    property retry : Retry = Retry::UnderLoad
    property retry_threshold : Int32 = 256
    # How long a client has to come back with the token of a Retry packet.
    property token_lifetime : Time::Span = 10.seconds
    # Connections served at once: a client beyond that is refused.
    property max_connections : Int32 = 10_000
    # Stateless resets and Version Negotiation packets sent per second.
    property max_stateless_per_second : Int32 = 100

    private class Entry
      getter connection : Connection
      getter wake = Channel(Nil).new(1)
      # The IDs its packets are found by.
      getter ids = [] of ConnectionID
      property? handshaking = true
      # The ID the client first sent to, before it knew one of the server's.
      getter initial_dcid : ConnectionID

      def initialize(@connection, @initial_dcid)
      end
    end

    @socket : UDPSocket?
    @entries = Hash(ConnectionID, Entry).new
    @connections = Set(Entry).new
    @handshakes = 0
    # Whether the kernel takes several datagrams at once.
    @grouping = false
    @mutex = Mutex.new
    @handler : Proc(Connection, Nil)?
    @closing = false
    @token_keys : Crypto::Keys
    @reset_key : Bytes
    @token_counter : UInt32
    @stateless_second = 0_i64
    @stateless_count = 0
    @done = Channel(Nil).new

    # *context* holds the certificate and the ALPN protocol. *secret* keys
    # the Retry tokens and the stateless resets: give the same to every
    # process and every start of a server, so that they outlive a restart.
    def initialize(@context : OpenSSL::SSL::Context::Server, @config : Config = Config.new,
                   secret : Bytes = Random::Secure.random_bytes(32))
      raise TLS::UnsupportedError.new("QUIC needs OpenSSL 3.5 or newer: this program is built with #{LibSSL::OPENSSL_VERSION}") unless TLS.available?
      hash = OpenSSL::Algorithm::SHA384
      @token_keys = Crypto::Keys.new(Crypto::Suite::AES256GCM, Crypto::HKDF.expand_label(hash, Crypto::HKDF.extract(hash, Bytes.empty, secret), "token", 48))
      @reset_key = Crypto::HKDF.expand_label(hash, Crypto::HKDF.extract(hash, Bytes.empty, secret), "reset", 32)
      @token_counter = Random::Secure.rand(UInt32)
    end

    # Binds a UDP socket. Returns the address bound: with port 0, the system
    # chose the port.
    def bind(host : String, port : Int32) : Socket::IPAddress
      socket = UDPSocket.new(Socket::IPAddress.new(host, port).family)
      socket.bind(host, port)
      enlarge_buffers(socket)
      @grouping = Batch.grouping?(socket)
      @socket = socket
      socket.local_address
    end

    # What the socket holds while the program is busy with something else. All
    # connections share it, and what does not fit is lost.
    SOCKET_BUFFER = 7_500_000

    private def enlarge_buffers(socket : UDPSocket) : Nil
      # some systems refuse a size that is too large, Linux gives less without a word
      resize_buffers(socket, SOCKET_BUFFER) || resize_buffers(socket, 1 << 20)
      got = Math.min(socket.recv_buffer_size, socket.send_buffer_size)
      {% if flag?(:linux) %} got //= 2 {% end %} # it counts its own overhead
      return if got >= SOCKET_BUFFER
      Log.warn { "the system limits the UDP socket to buffers of #{got} bytes: packets may be lost under load. On Linux, set net.core.rmem_max and net.core.wmem_max to #{SOCKET_BUFFER}" }
    end

    private def resize_buffers(socket : UDPSocket, size : Int32) : Bool
      socket.recv_buffer_size = size
      socket.send_buffer_size = size
      true
    rescue Socket::Error
      false
    end

    def connections : Int32
      @mutex.synchronize { @connections.size }
    end

    # Serves until `close`. *handler* is called, in a fiber of its own, with
    # each connection whose handshake completed. Raises when the socket fails.
    def listen(&handler : Connection ->) : Nil
      socket = @socket || raise Error.new("the server is not bound")
      @handler = handler
      buffer = Bytes.new(Connection::MAX_UDP_PAYLOAD_SIZE + 512)
      loop do
        size, address = socket.receive(buffer)
        begin
          receive(buffer[0, size], address)
        rescue ex
          Log.error(exception: ex) { "error handling a datagram" }
        end
      end
    rescue ex : IO::Error
      return if @closing || socket.nil? || socket.closed?
      Log.error(exception: ex) { "the socket failed, no more connections are served" }
      raise ex
    ensure
      @done.close
    end

    # Stops taking new connections, closes the others with *code* and
    # *reason*, and waits up to *timeout* for them to be over.
    def close(code : UInt64 = 0_u64, reason : String = "", timeout : Time::Span = 5.seconds) : Nil
      @closing = true
      entries = @mutex.synchronize { @connections.to_a }
      entries.each(&.connection.close(code, reason))

      deadline = Time.instant + timeout
      while connections > 0 && Time.instant < deadline
        sleep 10.milliseconds
      end
      @socket.try(&.close)
    end

    # :nodoc:
    def receive(datagram : Bytes, address : Socket::IPAddress) : Nil
      header = begin
        Packet.parse(datagram, Connection::LOCAL_CID_SIZE)
      rescue DecodeError
        return
      end

      if entry = @mutex.synchronize { @entries[header.dcid]? }
        entry.connection.receive(datagram, Time.instant, address)
        Endpoint.wake(entry.wake)
        return
      end

      case header.type
      when .initial?
        accept(header, datagram, address)
      when .unsupported?
        # only to datagrams large enough to be a client's first, and never
        # to more bytes than came (RFC 9000, section 6.1)
        if datagram.size >= Connection::MAX_DATAGRAM_SIZE && stateless_allowed?
          send(Packet.version_negotiation(header.dcid, header.scid), address)
        end
      when .one_rtt?
        stateless_reset(header, datagram, address)
      end
    end

    private def accept(header : Packet::Header, datagram : Bytes, address : Socket::IPAddress) : Nil
      return if @closing
      return if datagram.size < Connection::MAX_DATAGRAM_SIZE
      # a client's first destination ID is 8 bytes at least (section 7.2)
      return if header.dcid.size < 8

      original_dcid = header.dcid
      retry_scid = nil
      validated = false

      if header.token.empty?
        return send_retry(header, address) if retry?
      elsif odcid = open_token(header.token, address, header.dcid)
        original_dcid = odcid
        retry_scid = header.dcid
        validated = true
      else
        return refuse(header, address, TransportError::Code::INVALID_TOKEN)
      end

      if connections >= @max_connections
        return refuse(header, address, TransportError::Code::CONNECTION_REFUSED)
      end

      scid = ConnectionID.random(Connection::LOCAL_CID_SIZE)
      reset_key = @reset_key
      connection = Connection.server(@config, @context, Time.instant, scid: scid, dcid: header.scid,
        initial_dcid: header.dcid, original_dcid: original_dcid, retry_scid: retry_scid, address_validated: validated,
        reset_token: ->(cid : ConnectionID) { Server.reset_token(reset_key, cid) })
      connection.remote_address = address
      connection.local_address = @socket.try(&.local_address)
      entry = Entry.new(connection, header.dcid)

      connection.on_wake = -> { Endpoint.wake(entry.wake) }
      connection.on_connection_id = ->(cid : ConnectionID, added : Bool) do
        @mutex.synchronize do
          added ? name(entry, cid) : unname(entry, cid)
        end
        nil
      end

      @mutex.synchronize do
        @connections << entry
        @handshakes += 1
        name(entry, scid)
        name(entry, header.dcid)
      end

      connection.receive(datagram, Time.instant, address)
      spawn(name: "quic-connection") { drive(entry) }
    end

    private def name(entry : Entry, cid : ConnectionID) : Nil
      @entries[cid] = entry
      entry.ids << cid
    end

    private def unname(entry : Entry, cid : ConnectionID) : Nil
      @entries.delete(cid) if @entries[cid]?.same?(entry)
      entry.ids.delete(cid)
    end

    private def handshake_over(entry : Entry) : Nil
      return unless entry.handshaking?
      entry.handshaking = false
      @handshakes -= 1
    end

    private def retry? : Bool
      case @retry
      in .never?      then false
      in .always?     then true
      in .under_load? then handshakes >= @retry_threshold
      end
    end

    # Handshakes in progress.
    def handshakes : Int32
      @mutex.synchronize { @handshakes }
    end

    private def drive(entry : Entry) : Nil
      connection = entry.connection
      established = -> do
        # the client now uses the server's connection ID
        @mutex.synchronize do
          unname(entry, entry.initial_dcid)
          handshake_over(entry)
        end
        if handler = @handler
          spawn(name: "quic-handler") do
            handler.call(connection)
          rescue ex
            Log.error(exception: ex) { "unhandled exception in a connection handler" }
            connection.close(TransportError::Code::INTERNAL_ERROR.value, application: false)
          end
        end
        nil
      end

      batch = Batch.new(@socket || return, @grouping)
      Endpoint.drive(connection, entry.wake, established, -> { batch.flush }) do |datagram|
        connection.destination.try { |address| batch.add(datagram, address) }
      end
    rescue ex
      Log.error(exception: ex) { "connection failed" }
    ensure
      @mutex.synchronize do
        @connections.delete(entry)
        entry.ids.dup.each { |cid| unname(entry, cid) }
        handshake_over(entry)
      end
    end

    private def send(datagram : Bytes, address : Socket::IPAddress) : Nil
      @socket.try(&.send(datagram, to: address))
    rescue IO::Error
      # nothing to do about a datagram that cannot leave: the peer's
      # acknowledgements, or their absence, are what counts
    end

    # ---------------------------------------------------------------- Retry

    private def send_retry(header : Packet::Header, address : Socket::IPAddress) : Nil
      scid = ConnectionID.random(Connection::LOCAL_CID_SIZE)
      token = seal_token(header.dcid, address, scid)

      io = IO::Memory.new(64 + token.size)
      io.write_byte(0xf0_u8 | Random::Secure.rand(0x10).to_u8)
      io.write_bytes(VERSION_1, IO::ByteFormat::BigEndian)
      io.write_byte(header.scid.size.to_u8)
      io.write(header.scid.bytes)
      io.write_byte(scid.size.to_u8)
      io.write(scid.bytes)
      io.write(token)
      io.write(Crypto.retry_tag(header.dcid, io.to_slice))
      send(io.to_slice, address)
    end

    # A token holds the ID the client first sent to, and when it was made;
    # it is bound to the client's address and the ID the Retry packet gave.
    private def seal_token(original_dcid : ConnectionID, address : Socket::IPAddress, retry_scid : ConnectionID) : Bytes
      counter = @mutex.synchronize { @token_counter &+= 1 }
      # unique per token: the second it was made in, and a counter
      number = (Time.utc.to_unix.to_u64 << 30) | (counter & 0x3fff_ffff)

      plain = IO::Memory.new(32)
      plain.write_bytes(Time.utc.to_unix_ms, IO::ByteFormat::BigEndian)
      plain.write(original_dcid.bytes)

      token = Bytes.new(8 + plain.pos + Crypto::TAG_SIZE)
      IO::ByteFormat::BigEndian.encode(number, token)
      @mutex.synchronize { @token_keys.seal(number, token_binding(address, retry_scid), plain.to_slice, token + 8) }
      token
    end

    private def open_token(token : Bytes, address : Socket::IPAddress, retry_scid : ConnectionID) : ConnectionID?
      return nil if token.size < 8 + 8 + Crypto::TAG_SIZE || token.size > 8 + 8 + ConnectionID::MAX_SIZE + Crypto::TAG_SIZE
      number = IO::ByteFormat::BigEndian.decode(UInt64, token)
      sealed = token[8, token.size - 8].dup
      plain = @mutex.synchronize { @token_keys.open(number, token_binding(address, retry_scid), sealed) } || return nil

      made = Time.unix_ms(IO::ByteFormat::BigEndian.decode(Int64, plain))
      age = Time.utc - made
      return nil if age > @token_lifetime || age < -1.second
      ConnectionID.new(plain + 8)
    end

    private def token_binding(address : Socket::IPAddress, retry_scid : ConnectionID) : Bytes
      io = IO::Memory.new(64)
      io << address.address << '|' << address.port << '|'
      io.write(retry_scid.bytes)
      io.to_slice
    end

    # Tells a client the connection is refused, without keeping anything.
    private def refuse(header : Packet::Header, address : Socket::IPAddress, code : TransportError::Code) : Nil
      return unless stateless_allowed?
      keys = Crypto.initial_keys(header.dcid).server
      io = IO::Memory.new(64)
      Packet.write_long(io, Packet::Type::Initial, header.scid, ConnectionID.random(Connection::LOCAL_CID_SIZE), 1)
      payload = Frame::ConnectionClose.new(code.value, 0_u64, "").to_slice
      VarInt.write(io, 1 + payload.size + Crypto::TAG_SIZE, size: 2)
      Packet.write_number(io, 0_u64, 1)
      send(Packet.protect(keys, io.to_slice, 0_u64, 1, payload), address)
    end

    # ------------------------------------------------------ stateless reset

    # The token that lets a peer recognise a stateless reset for *cid*.
    def self.reset_token(key : Bytes, cid : ConnectionID) : Bytes
      OpenSSL::HMAC.digest(OpenSSL::Algorithm::SHA256, key, cid.bytes)[0, 16]
    end

    # A packet for a connection this server does not know, because it
    # restarted or gave up on it: tell the peer, so that it stops.
    private def stateless_reset(header : Packet::Header, datagram : Bytes, address : Socket::IPAddress) : Nil
      # smaller than what came, so that two servers cannot answer each other
      # for ever, and no smaller than a packet can be (section 10.3)
      size = Math.min(datagram.size - 1, 64)
      return if size < 5 + 16 + 1
      return unless stateless_allowed?

      packet = Random::Secure.random_bytes(size)
      packet[0] = 0x40_u8 | (packet[0] & 0x3f)
      Server.reset_token(@reset_key, header.dcid).copy_to(packet + (size - 16))
      send(packet, address)
    end

    private def stateless_allowed? : Bool
      @mutex.synchronize do
        second = Time.utc.to_unix
        if second != @stateless_second
          @stateless_second = second
          @stateless_count = 0
        end
        @stateless_count += 1
        @stateless_count <= @max_stateless_per_second
      end
    end
  end
end
