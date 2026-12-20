# Development environment for rattle-vm.
# Adds the Jujutsu multi-agent workflow tooling (jj >= 0.46 for --no-colocate),
# Python for scripts/jj_swarm.py, just for the workflow recipes, and Git for
# the colocated primary workspace / gh integration. Rust uses the host toolchain.
{ pkgs, ... }:

{
  packages = [
    pkgs.jujutsu
    pkgs.just
    pkgs.python3
    pkgs.git
  ];
}
