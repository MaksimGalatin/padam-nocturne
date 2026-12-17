class PadamNocturne < Formula
  include Language::Python::Virtualenv

  desc "Local-first AI memory MCP server with injection firewall, DLP shield, and X-Wing PQC"
  homepage "https://github.com/MaksimGalatin/padam-nocturne"
  url "https://github.com/MaksimGalatin/padam-nocturne/archive/refs/tags/v0.9.6.tar.gz"
  sha256 "5838bb3eb448a4dd89aaf6e41a170c3468020ac6fadc51585fb5b01955a00a5b"
  license :cannot_represent

  depends_on "python@3.12"

  def install
    virtualenv_install_with_resources
  end

  test do
    assert_match "0.9.6", shell_output("#{bin}/padam --version")
  end
end
