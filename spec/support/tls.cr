require "file_utils"

# A self-signed certificate for "localhost", made once per run.
module TestTLS
  DIR = File.tempname("quic-spec")

  class_getter(certificate : String) { generate; File.join(DIR, "cert.pem") }
  class_getter(key : String) { generate; File.join(DIR, "key.pem") }

  @@generated = false

  def self.generate : Nil
    return if @@generated
    Dir.mkdir_p(DIR)
    status = Process.run("openssl", ["req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:prime256v1", "-nodes",
                                     "-keyout", File.join(DIR, "key.pem"), "-out", File.join(DIR, "cert.pem"), "-days", "2",
                                     "-subj", "/CN=localhost", "-addext", "subjectAltName=DNS:localhost"],
      # the tool runs with its own libraries, whichever OpenSSL the specs are linked to
      env: {"LD_LIBRARY_PATH" => nil}, output: Process::Redirect::Close, error: Process::Redirect::Close)
    raise "openssl req failed" unless status.success?
    @@generated = true
    at_exit { FileUtils.rm_rf(DIR) }
  end

  def self.server_context(alpn : String? = "h3") : OpenSSL::SSL::Context::Server
    context = OpenSSL::SSL::Context::Server.new
    context.certificate_chain = certificate
    context.private_key = key
    context.alpn_protocol = alpn if alpn
    context
  end

  def self.client_context(trust : Bool = true) : OpenSSL::SSL::Context::Client
    context = OpenSSL::SSL::Context::Client.new
    context.ca_certificates = certificate if trust
    context
  end
end
