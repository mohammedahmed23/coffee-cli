# Homebrew Formula for Coffee
#
# Install on macOS or Linux via tap (`mohammedahmed23/homebrew-tap`):
#   brew install mohammedahmed23/tap/coffee
# Update anytime:
#   brew upgrade coffee

class Coffee < Formula
  desc "Understand terminal commands before you execute them"
  homepage "https://github.com/mohammedahmed23/coffee-cli"
  license "MIT"
  version "0.2.2"

  on_macos do
    on_arm do
      url "https://github.com/mohammedahmed23/coffee-cli/releases/download/v#{version}/coffee-v#{version}-aarch64-apple-darwin.tar.gz"
      sha256 "83296ce6a0aab29ad140eb62ebde57f653faf635a4be3ca52bf19fa0a76171ae"
    end

    on_intel do
      url "https://github.com/mohammedahmed23/coffee-cli/releases/download/v#{version}/coffee-v#{version}-x86_64-apple-darwin.tar.gz"
      sha256 "c5c9253d68b83c41e5169fe3b5c99f53a25e06faf961bcd19ca00b00e49ae0a6"
    end
  end

  on_linux do
    on_arm do
      url "https://github.com/mohammedahmed23/coffee-cli/releases/download/v#{version}/coffee-v#{version}-aarch64-unknown-linux-musl.tar.gz"
      sha256 "8e47c6b79fcbeace501923c592eea35478e1427512b156fd52c680f1cca96986"
    end

    on_intel do
      url "https://github.com/mohammedahmed23/coffee-cli/releases/download/v#{version}/coffee-v#{version}-x86_64-unknown-linux-musl.tar.gz"
      sha256 "1331065bc99da7e5758794cd5937d1c648151c54b62051eabaab4054b0cc66dd"
    end
  end

  def install
    bin.install "coffee"
    doc.install "README.md", "LICENSE", "SECURITY.md", "CHANGELOG.md"
  end

  test do
    assert_match "Understand before you execute", shell_output("#{bin}/coffee --help")
    json_out = shell_output("#{bin}/coffee explain --json 'ls -la /tmp'")
    assert_match "\"overall\": \"INFO\"", json_out
  end
end
