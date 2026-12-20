# Pinned OpenRattle compiler build.
#
# OpenRattle is self-hosting: bootstrap.sh builds stage 0 (AnTT) with Cargo,
# uses AnTT to build a bootstrap compiler, then rebuilds the compiler four times
# and requires the last two O3 builds to match byte for byte. Upstream documents
# the full bootstrap as 4-6 hours on 12 cores and 32 GiB RAM on x86-64 Linux.
# Everything is pinned: source revision, nixpkgs/rust-overlay (flake.lock), the
# antt/rust-toolchain.toml nightly, and the vendored crates.
{ pkgs, lib, rust-overlay }:

let
  rustPkgs = pkgs.extend rust-overlay.overlays.default;

  rev = "163b03906d4975a2dda42ca4547afa9171dc39f6";

  src = pkgs.fetchFromGitHub {
    owner = "openrattleorg";
    repo = "rattle";
    inherit rev;
    hash = "sha256-cipr+/iN5xqa94pgKzEEZ9Iml77lmjkTyzBcmOePKqE=";
  };

  # antt/rust-toolchain.toml pins nightly-2026-08-15; bootstrap builds AnTT and
  # the image for x86_64-unknown-linux-musl.
  rustToolchain = rustPkgs.rust-bin.nightly."2026-08-15".minimal.override {
    targets = [ "x86_64-unknown-linux-musl" ];
  };

  # bootstrap/image reuses antt/Cargo.lock; all dependencies are crates.io.
  cargoDeps = pkgs.rustPlatform.fetchCargoVendor {
    name = "openrattle-cargo-deps";
    inherit src;
    cargoRoot = "antt";
    hash = "sha256-cnNuZg0f7a1LmkDVX9HchwPwmJa75VQang1v/XrYjGE=";
  };
in
pkgs.stdenv.mkDerivation {
  pname = "openrattle";
  version = "0.0.0-unstable-${builtins.substring 0 7 rev}";

  inherit src;

  nativeBuildInputs = [
    rustToolchain
    pkgs.gcc
  ];

  postPatch = ''
    patchShebangs rattle
    find rattle -type f -name '*.sh' -exec chmod +x {} +
  '';

  # Cargo runs offline against the vendored crates. build_image preserves
  # CARGO_HOME (but not other env vars) under env -i.
  preBuild = ''
    export HOME="$TMPDIR"
    export CARGO_HOME="$TMPDIR/cargo-home"
    mkdir -p "$CARGO_HOME"
    sed "s|@vendor@|${cargoDeps}|g" "${cargoDeps}/.cargo/config.toml" > "$CARGO_HOME/config.toml"
    printf '\n[net]\noffline = true\n' >> "$CARGO_HOME/config.toml"
  '';

  buildPhase = ''
    runHook preBuild
    (cd rattle && ./bootstrap.sh)
    runHook postBuild
  '';

  installPhase = ''
    runHook preInstall
    install -D -m755 rattle/build/rattle "$out/bin/rattle"
    install -D -m644 rattle/LICENSE "$out/share/openrattle/LICENSE"
    install -D -m644 rattle/NOTICE "$out/share/openrattle/NOTICE"
    runHook postInstall
  '';

  # Keep upstream's final stage-5 binary byte-for-byte.
  dontFixup = true;
  dontCheck = true;

  meta = {
    description = "OpenRattle compiler (Rattle language with machine-checked proofs)";
    homepage = "https://github.com/openrattleorg/rattle";
    license = lib.licenses.asl20;
    mainProgram = "rattle";
    platforms = [ "x86_64-linux" ];
  };
}
