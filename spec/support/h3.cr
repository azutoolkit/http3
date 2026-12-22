require "json"
require "./tls"
require "../../src/http3"

# A small HTTP/3 client: enough to send well-formed and malformed requests
# and read what comes back.
class H3Client
  alias W = HTTP3::Wire

  record Response, status : Int32, headers : Hash(String, String), body : Bytes do
    def text : String
      String.new(body)
    end
  end

  getter quic : QUIC::Client
  getter! control : QUIC::Stream

  def initialize(port : Int32, settings : Bool = true, config : QUIC::Config = QUIC::Config.new)
    @quic = QUIC::Client.connect("127.0.0.1", port, TestTLS.client_context, "h3", config, hostname: "localhost")
    if settings
      @control = stream = uni(W::STREAM_CONTROL)
      stream.write(W.frame(W::SETTINGS, Bytes.empty))
    end
  end

  def connection : QUIC::Connection
    @quic.connection
  end

  def close : Nil
    @quic.close(HTTP3::Code::NO_ERROR.value)
  end

  # Opens a unidirectional stream of *type*.
  def uni(type : UInt64) : QUIC::Stream
    stream = connection.open_stream(bidirectional: false)
    io = IO::Memory.new
    QUIC::VarInt.write(io, type)
    stream.write(io.to_slice)
    stream
  end

  def stream : QUIC::Stream
    stream = connection.open_stream
    stream.read_timeout = 5.seconds
    stream
  end

  def self.fields(method = "GET", path = "/", authority : String? = "localhost", scheme : String? = "https", extra = [] of {String, String})
    fields = [{":method", method}]
    fields << {":scheme", scheme} if scheme
    fields << {":authority", authority} if authority
    fields << {":path", path}
    fields.concat(extra)
    fields
  end

  def self.headers(fields : Array({String, String})) : Bytes
    W.frame(W::HEADERS, QPACK::Encoder.encode(fields))
  end

  def self.data(bytes : Bytes | String) : Bytes
    W.frame(W::DATA, bytes.to_slice)
  end

  def request(method = "GET", path = "/", headers = [] of {String, String}, body : Bytes | String | Nil = nil) : Response
    send(H3Client.fields(method, path, extra: headers), body)
  end

  # Sends a request made of *fields* as they are, and reads the response.
  def send(fields : Array({String, String}), body : Bytes | String | Nil = nil) : Response
    stream = self.stream
    stream.write(H3Client.headers(fields))
    stream.write(H3Client.data(body)) if body
    stream.close_write
    read(stream)
  end

  # Sends *bytes* on a new request stream, ends it, and reads the response.
  def raw(bytes : Bytes) : Response
    stream = self.stream
    stream.write(bytes)
    stream.close_write
    read(stream)
  end

  def read(stream : QUIC::Stream) : Response
    status = 0
    headers = {} of String => String
    body = IO::Memory.new
    while type = W.varint?(stream)
      payload = Bytes.new(W.varint(stream).to_i)
      stream.read_fully(payload)
      case type
      when W::HEADERS
        QPACK::Decoder.decode(payload, 65_536).each do |name, value|
          if name == ":status"
            status = value.to_i
          else
            headers[name] = headers[name]?.try { |previous| "#{previous}, #{value}" } || value
          end
        end
      when W::DATA
        body.write(payload)
      end
    end
    Response.new(status, headers, body.to_slice)
  end

  # The code a request stream was reset with by the server.
  def reset_code(stream : QUIC::Stream) : HTTP3::Code?
    read(stream)
    nil
  rescue ex : QUIC::StreamError
    HTTP3::Code.from_value?(ex.code)
  end

  # Waits for the server to close the connection; the code it gave.
  def closed_with(timeout = 5.seconds) : HTTP3::Code?
    deadline = Time.instant + timeout
    while connection.open? && Time.instant < deadline
      sleep 5.milliseconds
    end
    error = connection.close_error || return nil
    HTTP3::Code.from_value?(error.code)
  end

  def open? : Bool
    connection.open?
  end
end

module H3Spec
  # The handler every spec server runs.
  HANDLER = HTTP::Handler::HandlerProc.new do |ctx|
    request = ctx.request
    response = ctx.response
    case request.path
    when "/echo"
      response.content_type = "application/octet-stream"
      if body = request.body
        IO.copy(body, response)
      end
    when "/big"
      chunk = Bytes.new(16_384, 0x61_u8)
      request.query_params["n"].to_i.times { response.write(chunk) }
    when "/boom"
      raise "boom"
    when "/late-boom"
      response.print "started"
      response.flush
      raise "boom"
    when "/hints"
      if response.is_a?(HTTP3::Response)
        2.times { |i| response.early_hints(HTTP::Headers{"Link" => "</#{i}.css>; rel=preload"}) }
      end
      response.print "hinted"
    when "/ignore-body"
      response.print "ignored"
    when "/slow"
      sleep (request.query_params["ms"]? || "200").to_i.milliseconds
      response.print "slow"
    when "/headers"
      response.content_type = "application/json"
      response.headers["Connection"] = "close"
      response.headers["X-Mixed-Case"] = "kept"
      response.cookies << HTTP::Cookie.new("a", "b")
      response.print request.headers.to_h.to_json
    when "/status"
      response.status_code = request.query_params["code"].to_i
    when "/read-error"
      begin
        request.body.try(&.gets_to_end)
        response.print "read"
      rescue ex : IO::Error
        response.print "error: #{ex.message}"
      end
    else
      response.content_type = "text/plain"
      response.print "#{request.method} #{request.resource} #{request.version} body=#{request.body.nil? ? "none" : "some"} from=#{request.remote_address.nil? ? "?" : "known"}"
    end
  end

  def self.with_server(config = HTTP3::Config.new, &)
    server = HTTP3::Server.new(TestTLS.server_context(nil), HANDLER, config)
    port = server.bind("127.0.0.1", 0).port
    spawn { server.listen }
    begin
      yield port, server
    ensure
      server.close(1.second)
    end
  end

  def self.with_client(config = HTTP3::Config.new, &)
    with_server(config) do |port, server|
      client = H3Client.new(port)
      begin
        yield client, server
      ensure
        client.close
      end
    end
  end
end
