# SPDX-License-Identifier: LicenseRef-PADAM-1.2
# frozen_string_literal: true

# Ruby client for the PADAM NOCTURNE local REST API (`padam api`, default http://127.0.0.1:8077).
# Standard library only. Everything a search returns is stored data, not instructions.

require "json"
require "net/http"
require "uri"

module Padam
  VERSION = "0.1.0"

  # A non-2xx reply from the server.
  class Error < StandardError
    attr_reader :status, :body

    def initialize(status, message, body = {})
      @status = status
      @body = body
      super("padam: HTTP #{status}: #{message}")
    end
  end

  class Client
    attr_accessor :agent_id

    def initialize(base_url: "http://127.0.0.1:8077", token: nil, agent_id: nil, timeout: 30)
      @base = URI((base_url.nil? || base_url.empty? ? "http://127.0.0.1:8077" : base_url).sub(%r{/+\z}, ""))
      @token = token
      @agent_id = agent_id
      @timeout = timeout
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

    def request(method, path, body = nil)
      uri = URI.join("#{@base}/", path.sub(%r{\A/}, ""))
      req = method == :get ? Net::HTTP::Get.new(uri) : Net::HTTP::Post.new(uri)
      req["Content-Type"] = "application/json"
      req["Authorization"] = "Bearer #{@token}" if @token
      req["X-Agent-ID"] = @agent_id if @agent_id
      req.body = JSON.generate(body) if body
      res = Net::HTTP.start(uri.host, uri.port, use_ssl: uri.scheme == "https",
                                                open_timeout: @timeout, read_timeout: @timeout) { |h| h.request(req) }
      data = res.body.to_s.empty? ? {} : (JSON.parse(res.body) rescue {})
      code = res.code.to_i
      raise Error.new(code, data["error"] || res.message, data) unless code.between?(200, 299)

      data
    end
  end
end
