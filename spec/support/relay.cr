require "socket"

# Stands between one client and a server, and can lose what the server sends.
class LossyRelay
  property? lossy = false
  @client : Socket::IPAddress?

  def initialize(server_port : Int32)
    @front = UDPSocket.new
    @front.bind("127.0.0.1", 0)
    @back = UDPSocket.new
    @back.connect("127.0.0.1", server_port)
    spawn to_server
    spawn to_client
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

  private def to_client : Nil
    buffer = Bytes.new(65_536)
    loop do
      size, _ = @back.receive(buffer)
      client = @client
      @front.send(buffer[0, size], client) if client && !lossy?
    end
  rescue IO::Error
  end
end
