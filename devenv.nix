# Development environment for rattle-vm.
# Provides the Jujutsu multi-agent workflow tooling (jj >= 0.46 for
# --no-colocate, just, Python, Git; see AGENTS.md and .agents/skills/jj-swarm),
# a Rust stable toolchain with the wasm32 target required by vm-interp, and the
# pinned OpenRattle compiler exposed as rattle with RATTLE_BIN for the
# differential conformance harness (nix/openrattle.nix).
{ pkgs, lib, config, inputs, ... }:
let
  openrattle = import ./nix/openrattle.nix {
    inherit pkgs lib;
    rust-overlay = inputs.rust-overlay;
  };
in
{
  packages = with pkgs; [
    openssl
    pkg-config
    perl
    git
    jujutsu
    just
    python3
    openrattle
  ];

  env.RATTLE_BIN = "${openrattle}/bin/rattle";

  languages.rust = {
    enable = true;
    channel = "stable";
    targets = [ "wasm32-unknown-unknown" "wasm32-wasip1" ];
  };

  enterTest = ''
    just check
    just test
  '';
}
