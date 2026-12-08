class Nyx < Formula
  desc "Post-quantum, local-first password manager"
  homepage "https://github.com/galawaydude/nyx"
  url "https://github.com/galawaydude/nyx/archive/refs/tags/v0.1.0.tar.gz"
  sha256 "548b31ef45741a685ea81eca93dd7a1917664aead3dab42be4ed212b6179cef8"
  license any_of: ["MIT", "Apache-2.0"]
  head "https://github.com/galawaydude/nyx.git", branch: "main"

  depends_on "cmake" => :build
  depends_on "rust" => :build

  def install
    system "cargo", "install", *std_cargo_args(path: "crates/nyx-cli")
    system "cargo", "install", *std_cargo_args(path: "crates/nyx-remote-server")
    bash_completion.install "dist/completions/nyx.bash" => "nyx"
    zsh_completion.install "dist/completions/_nyx"
    fish_completion.install "dist/completions/nyx.fish"
    pkgshare.install "extensions/browser" => "browser-extension"
    rm_r pkgshare/"browser-extension/test"
  end

  service do
    run [opt_bin/"nyx", "daemon"]
    keep_alive true
    log_path var/"log/nyx.log"
    error_log_path var/"log/nyx.log"
  end

  test do
    assert_match version.to_s, shell_output("#{bin}/nyx --version")
  end
end
