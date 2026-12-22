# An HTTP/3 server to try clients and conformance suites against:
#
#   crystal run samples/server.cr -- cert.pem key.pem 4443 [retry]
require "../src/http3"

context = OpenSSL::SSL::Context::Server.new
context.certificate_chain = ARGV[0]
context.private_key = ARGV[1]
server = HTTP3::Server.new(context) do |ctx|
  request = ctx.request
  case request.path
  when "/echo"
    ctx.response.content_type = request.headers["content-type"]? || "application/octet-stream"
    if body = request.body
      IO.copy(body, ctx.response)
    end
  when "/big"
    ctx.response.content_type = "application/octet-stream"
    chunk = Bytes.new(16_384, 0x61_u8)
    (request.query_params["n"]? || "64").to_i.times { ctx.response.write(chunk) }
  when "/boom"
    raise "boom"
  else
    ctx.response.content_type = "text/plain"
    ctx.response.headers["x-version"] = request.version
    ctx.response.print "hello #{request.method} #{request.resource} host=#{request.headers["Host"]?} from=#{request.remote_address}"
  end
end
server.quic.retry = QUIC::Server::Retry::Always if ARGV[3]? == "retry"
server.bind("127.0.0.1", ARGV[2].to_i)
puts "listening"
STDOUT.flush
server.listen
