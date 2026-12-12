# Compilation croisée Windows depuis NixOS :
#   nix-shell --run 'rustup target add x86_64-pc-windows-gnu && cargo build --release --target x86_64-pc-windows-gnu'
# Résultat : target/x86_64-pc-windows-gnu/release/netwatch.exe
# (si aucune toolchain rustup n'est installée : rustup default stable)
{ pkgs ? import <nixpkgs> { } }:
let
  mingw = pkgs.pkgsCross.mingwW64;
in
pkgs.mkShell {
  # rustup : fournit rustc/cargo et la cible Windows ; mingw : le linker x86_64-w64-mingw32-gcc
  nativeBuildInputs = [ pkgs.rustup mingw.stdenv.cc ];
  # bibliothèque pthreads pour Windows, que le linker doit trouver
  RUSTFLAGS = "-L native=${mingw.windows.pthreads}/lib";
}
