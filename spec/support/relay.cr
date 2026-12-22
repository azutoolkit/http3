require "socket"

# Stands between one client and a server, and can lose what the server sends.
class LossyRelay
  property? lossy = false
  @client : Socket::IPAddress?
  @server_port : Int32
  @back : UDPSocket

  def initialize(server_port : Int32)
    @front = UDPSocket.new
    @front.bind("127.0.0.1", 0)
    @server_port = server_port
    @back = back
    spawn to_server
    spawn to_client(@back)
  end

  # The server sees the client at another port from now on, and what it sends
  # to the last one is lost: a NAT forgot the client.
  def rebind : Nil
    before = @back
    @back = back
    spawn to_client(@back)
    before.close
  end

  private def back : UDPSocket
    socket = UDPSocket.new
    socket.connect("127.0.0.1", @server_port)
    socket
  end

  def port : Int32
    @front.local_address.port
  end

  def close : Nil
    @front.close
    @back.close
  end

  private def to_server : Nil
    buffer = Bytes.new(65_536)
    loop do
      size, @client = @front.receive(buffer)
      @back.send(buffer[0, size])
    end
  rescue IO::Error
  end

  private def to_client(back : UDPSocket) : Nil
    buffer = Bytes.new(65_536)
    loop do
      size, _ = back.receive(buffer)
      client = @client
      @front.send(buffer[0, size], client) if client && !lossy?
    end
  rescue IO::Error
  end
end
