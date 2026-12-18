# frozen_string_literal: true

require_relative "lib/padam"

Gem::Specification.new do |s|
  s.name        = "padam"
  s.version     = Padam::VERSION
  s.summary     = "Ruby client for the PADAM NOCTURNE local REST API"
  s.description = "Client for PADAM NOCTURNE, a local-first memory server for AI agents: write, search, forget with a receipt, approve or reject quarantined records."
  s.authors     = ["Maksim Halatsin"]
  s.email       = ["contact@codeofdigitaleternity.com"]
  s.homepage    = "https://github.com/MaksimGalatin/padam-nocturne/tree/main/sdks/ruby"
  s.license     = "Apache-2.0"
  s.files       = ["lib/padam.rb", "README.md", "LICENSE", "NOTICE"]
  s.require_paths = ["lib"]
  s.required_ruby_version = ">= 3.0"
  s.metadata = {
    "source_code_uri" => "https://github.com/MaksimGalatin/padam-nocturne",
    "homepage_uri" => "https://aifa.works",
    "rubygems_mfa_required" => "true"
  }
end
