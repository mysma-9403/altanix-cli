# typed: false
# frozen_string_literal: true

class Altanix < Formula
  desc "Altanix Verified Changes Engine — Architectural Code Review, Full-Repo Audit & SARIF 2.1.0 CLI"
  homepage "https://altanix.dev"
  version "0.1.0"
  license "MIT"

  on_macos do
    if Hardware::CPU.arm?
      url "https://altanix.dev/releases/altanix-darwin-arm64.tar.gz"
      sha256 "6cb4d3ea239ad2f1b834dc1acf852ec6af548eebb26d8b851fe4746d06237801"
    else
      url "https://altanix.dev/releases/altanix-darwin-amd64.tar.gz"
      sha256 "6cb4d3ea239ad2f1b834dc1acf852ec6af548eebb26d8b851fe4746d06237801"
    end
  end

  on_linux do
    url "https://altanix.dev/releases/altanix-linux-amd64.tar.gz"
    sha256 "490f58c26262f75024c567bd9a3275b77ccb465d614b57cb369c2a28012b650f"
  end

  def install
    bin.install "altanix"
  end

  test do
    assert_match "altanix", shell_output("#{bin}/altanix --help")
  end
end
