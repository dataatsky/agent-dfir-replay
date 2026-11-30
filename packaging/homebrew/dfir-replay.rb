class DfirReplay < Formula
  desc "Non-deterministic AI Incident Reconstruction & Counterfactual Ablation for Multi-Agent Systems"
  homepage "https://github.com/dataatsky/agent-dfir-replay"
  license "Apache-2.0"
  head "https://github.com/dataatsky/agent-dfir-replay.git", branch: "main"

  depends_on "go" => :build
  depends_on "sqlite"

  def install
    ldflags = %W[
      -s -w
      -X github.com/agent-dfir/dfir-replay/internal/cli.Version=#{version}
    ]
    ENV["CGO_ENABLED"] = "0"
    system "go", "build", "-trimpath", *std_go_args(ldflags: ldflags, output: bin/"dfir-replay"), "./cmd/dfir-replay"
    system "go", "build", "-trimpath", *std_go_args(ldflags: "-s -w", output: bin/"scenario-poisoning"), "./cmd/scenario-poisoning"
  end

  test do
    assert_match "dfir-replay", shell_output("#{bin}/dfir-replay version")
  end
end
