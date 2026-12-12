{
  description = "Open Rex terminal sessions as Herdr workspaces";

  inputs = {
    nixpkgs.url = "github:nixos/nixpkgs/nixpkgs-unstable";
    # libghostty-vt and its Rust binding come from Herdr's tree.
    herdr = {
      url = "github:ogulcancelik/herdr/v0.9.5";
      flake = false;
    };
  };

  outputs = {
    nixpkgs,
    herdr,
    ...
  }: let
    forAllSystems = make: nixpkgs.lib.genAttrs ["x86_64-linux" "aarch64-linux" "aarch64-darwin" "x86_64-darwin"] (system: let
      pkgs = nixpkgs.legacyPackages.${system};
      # Mirrors herdr's nix/package.nix: libghostty-vt's Zig packages, fetched
      # by Nix so the build needs no network for them.
      zigDeps = pkgs.callPackage "${herdr}/vendor/libghostty-vt/build.zig.zon.nix" {
        name = "herdr-rex-libghostty-vt-zig-cache";
        linkFarm = name: entries:
          pkgs.runCommand name {} ''
            mkdir -p $out
            ${pkgs.lib.concatMapStringsSep "\n" (entry: "cp -rL ${entry.path} $out/${entry.name}") entries}
          '';
      };
      env = {
        LIBGHOSTTY_VT_ZIG_SYSTEM_DIR = zigDeps;
        ZIG = pkgs.lib.getExe pkgs.zig_0_16;
        LIBGHOSTTY_VT_OPTIMIZE = "ReleaseFast";
      };
    in make pkgs env);
  in {
    packages = forAllSystems (pkgs: env: {
      default = pkgs.rustPlatform.buildRustPackage {
        pname = "herdr-rex";
        version = (builtins.fromTOML (builtins.readFile ./Cargo.toml)).package.version;
        src = pkgs.lib.fileset.toSource {
          root = ./.;
          fileset = pkgs.lib.fileset.unions [./Cargo.toml ./Cargo.lock ./src];
        };
        cargoLock = {
          lockFile = ./Cargo.lock;
          outputHashes."ghostty-vt-0.0.0" = "sha256-N7e7oCKxeCoxek6UT8Lweq16rSsQQi34QMb7C2iNpm8=";
        };
        inherit env;
        nativeBuildInputs = [pkgs.git pkgs.pkg-config] ++ pkgs.lib.optionals pkgs.stdenv.hostPlatform.isDarwin [pkgs.cctools pkgs.xcbuild];
        preBuild = ''
          ln -s ${herdr}/vendor "$TMPDIR/vendor"
          export ZIG_GLOBAL_CACHE_DIR="$TMPDIR/zig-global-cache"
          export ZIG_LOCAL_CACHE_DIR="$TMPDIR/zig-local-cache"
        '';
        meta.mainProgram = "herdr-rex";
      };
    });
    devShells = forAllSystems (pkgs: env: {
      default = pkgs.mkShell {
        packages = with pkgs; [cargo rustc clippy rustfmt rust-analyzer zig_0_16 pkg-config git python3];
        inherit env;
      };
    });
  };
}
