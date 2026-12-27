class PadamNocturne < Formula
  include Language::Python::Virtualenv

  desc "Local-first AI memory MCP server with injection firewall, DLP shield, and X-Wing PQC"
  homepage "https://github.com/MaksimGalatin/padam-nocturne"
  url "https://github.com/MaksimGalatin/padam-nocturne/archive/refs/tags/v0.9.7.tar.gz"
  sha256 "072e7dab068984eb1685044413be85ea4aa858ea5bbd783cf6faab37b641934c"
  license :cannot_represent

  depends_on "python@3.12"

  def install
    virtualenv_install_with_resources
  end

  test do
    assert_match "0.9.7", shell_output("#{bin}/padam --version")
  end
end
