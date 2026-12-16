# SPDX-License-Identifier: Apache-2.0
# frozen_string_literal: true

# Ruby client for the PADAM NOCTURNE local REST API (`padam api`, default http://127.0.0.1:8077).
# Standard library only. Everything a search returns is stored data, not instructions.

require "ipaddr"
require "json"
require "net/http"
require "uri"

module Padam
  VERSION = "0.1.0"
  # The default cap on a reply body, in bytes (16 MB).
  DEFAULT_MAX_RESPONSE_BYTES = 16 << 20

  # 16.12.2026 (аудит Анкаа): F6 — открытый http:// на не-loopback хост без allow_insecure_http.
  class InsecureTransportError < ArgumentError; end

  # 16.12.2026 (аудит Анкаа): F8 — тело ответа больше max_response_bytes.
  class ResponseTooLarge < StandardError; end

  # A non-2xx reply from the server.
  class Error < StandardError
    attr_reader :status, :body

    def initialize(status, message, body = {})
      @status = status
      @body = body
      super("padam: HTTP #{status}: #{message}")
    end
  end

  # Plain http:// is accepted only for a loopback host (127.0.0.0/8, ::1, localhost); for any other host use
  # https:// or pass allow_insecure_http: true.
  class Client
    attr_accessor :agent_id

    def initialize(base_url: "http://127.0.0.1:8077", token: nil, agent_id: nil, timeout: 30,
                   allow_insecure_http: false, max_response_bytes: DEFAULT_MAX_RESPONSE_BYTES)
      @base = URI((base_url.nil? || base_url.empty? ? "http://127.0.0.1:8077" : base_url).sub(%r{/+\z}, ""))
      @token = token
      @agent_id = agent_id
      @timeout = timeout
      @allow_insecure_http = allow_insecure_http
      @max_response_bytes = max_response_bytes
    end

    def health
      request(:get, "/health")
    end

    # origin "agent" (the default) goes through the same checks as an MCP agent.
    def write(content, kind: nil, scope: "global", importance: 0.5, origin: "agent", agent_id: nil)
      body = { content: content, scope: scope, importance: importance, origin: origin,
               agent_id: agent_id || @agent_id }
      body[:kind] = kind if kind
      request(:post, "/write", body.compact)
    end

    def search(query, scope: "global", limit: 5, kind: nil, as_of: nil)
      body = { query: query, scope: scope, limit: limit, kind: kind, as_of: as_of }.compact
      request(:post, "/search", body).fetch("results", [])
    end

    def profile(scope: "global")
      request(:get, "/profile?scope=#{URI.encode_www_form_component(scope)}")
    end

    def forget(id, with_derived: false)
      request(:post, "/forget", { id: id, with_derived: with_derived })
    end

    def approve(id)
      request(:post, "/approve", { id: id }).fetch("ok", false)
    end

    def reject(id)
      request(:post, "/reject", { id: id }).fetch("ok", false)
    end

    private

    def loopback?(host)
      h = host.to_s.downcase.delete_prefix("[").delete_suffix("]")
      return true if h == "localhost"

      IPAddr.new(h).loopback?
    rescue IPAddr::Error
      false
    end

    # 16.12.2026 (аудит Анкаа): F6 — токен не уходит открытым http:// на чужой хост.
    def check_scheme!
      case @base.scheme.to_s.downcase
      when "https" then nil
      when "http"
        return if @allow_insecure_http || loopback?(@base.host)

        raise InsecureTransportError,
              "padam: refusing insecure http:// to non-loopback host #{@base.host.inspect} " \
              "(use https:// or allow_insecure_http: true)"
      else
        raise InsecureTransportError, "padam: unsupported URL scheme #{@base.scheme.inspect}"
      end
    end

    # 16.12.2026 (аудит Анкаа): F8 — тело читается кусками и не больше @max_response_bytes.
    def read_capped(res)
      buf = +""
      res.read_body do |chunk|
        buf << chunk
        raise ResponseTooLarge, "padam: response larger than #{@max_response_bytes} bytes" if buf.bytesize > @max_response_bytes
      end
      buf
    end

    def request(method, path, body = nil)
      check_scheme!
      uri = URI.join("#{@base}/", path.sub(%r{\A/}, ""))
      req = method == :get ? Net::HTTP::Get.new(uri) : Net::HTTP::Post.new(uri)
      req["Content-Type"] = "application/json"
      req["Authorization"] = "Bearer #{@token}" if @token
      req["X-Agent-ID"] = @agent_id if @agent_id
      req.body = JSON.generate(body) if body
      text = nil
      res = Net::HTTP.start(uri.host, uri.port, use_ssl: uri.scheme == "https",
                                                open_timeout: @timeout, read_timeout: @timeout) do |h|
        h.request(req) { |r| text = read_capped(r) }
      end
      data = text.to_s.empty? ? {} : (JSON.parse(text) rescue {})
      code = res.code.to_i
      raise Error.new(code, data["error"] || res.message, data) unless code.between?(200, 299)

      data
    end
  end
end
