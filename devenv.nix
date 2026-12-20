# Development environment for rattle-vm.
# Provides the Jujutsu multi-agent workflow tooling (jj >= 0.46 for
# --no-colocate, just, Python, Git; see AGENTS.md and .agents/skills/jj-swarm)
# and a Rust stable toolchain with the wasm32 target required by vm-interp.
{ pkgs, lib, config, inputs, ... }:
{
  packages = with pkgs; [
    openssl
    pkg-config
    perl
    git
    jujutsu
    just
    python3
  ];

  languages.rust = {
    enable = true;
    channel = "stable";
    targets = [ "wasm32-unknown-unknown" ];
  };

  enterTest = ''
    just check
    just test
  '';
}
