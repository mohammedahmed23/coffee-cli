# Homebrew Formula Template for Coffee
#
# NOTE: This is a template for a Homebrew tap (e.g., `homebrew-tap/Formula/coffee.rb`).
# Coffee is not yet published to Homebrew core. Before publishing a release tap:
#   1. Tag a release (e.g., `v0.2.2`) and run `.github/workflows/release.yml`.
#   2. Replace every `REPLACE_WITH_*` placeholder below with the actual version
#      and SHA-256 values from `SHA256SUMS.txt`.

class Coffee < Formula
  desc "Understand terminal commands before you execute them"
  homepage "https://github.com/mohammedahmed23/coffee-cli"
  license "MIT"
  version "0.2.2" # REPLACE_WITH_RELEASE_VERSION

  on_macos do
    on_arm do
      url "https://github.com/mohammedahmed23/coffee-cli/releases/download/v#{version}/coffee-v#{version}-aarch64-apple-darwin.tar.gz"
      sha256 "REPLACE_WITH_SHA256_AARCH64_APPLE_DARWIN"
    end

    on_intel do
      url "https://github.com/mohammedahmed23/coffee-cli/releases/download/v#{version}/coffee-v#{version}-x86_64-apple-darwin.tar.gz"
      sha256 "REPLACE_WITH_SHA256_X86_64_APPLE_DARWIN"
    end
  end

  on_linux do
    on_arm do
      url "https://github.com/mohammedahmed23/coffee-cli/releases/download/v#{version}/coffee-v#{version}-aarch64-unknown-linux-musl.tar.gz"
      sha256 "REPLACE_WITH_SHA256_AARCH64_LINUX_MUSL"
    end

    on_intel do
      url "https://github.com/mohammedahmed23/coffee-cli/releases/download/v#{version}/coffee-v#{version}-x86_64-unknown-linux-musl.tar.gz"
      sha256 "REPLACE_WITH_SHA256_X86_64_LINUX_MUSL"
    end
  end

  def install
    bin.install "coffee"
  end

  test do
    assert_match "Understand before you execute", shell_output("#{bin}/coffee --help")
    json_out = shell_output("#{bin}/coffee explain --json 'ls -la /tmp'")
    assert_match "\"overall\": \"INFO\"", json_out
  end
end
