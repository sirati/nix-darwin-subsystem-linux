{
  description = "HyperCage — 100% pure-Rust guest-kernel-less KVM/HVF container sandbox with co-permission dropping";

  inputs = {
    nixpkgs.url = "github:NixOS/nixpkgs/nixpkgs-unstable";
    unit2nix = {
      url = "github:brittonr/unit2nix/bf5ab90a9e596247e42c4ef32aefc94b80ff095e";
      inputs.nixpkgs.follows = "nixpkgs";
    };
  };

  outputs =
    {
      self,
      nixpkgs,
      unit2nix,
    }:
    let
      systems = [
        "x86_64-linux"
        "aarch64-linux"
        "aarch64-darwin"
      ];
      forSystems = nixpkgs.lib.genAttrs systems;
    in
    {
      packages = forSystems (
        system:
        let
          ws = self.legacyPackages.${system}.ws;
        in
        {
          default = ws.workspaceMembers."hypercage".build;
          hypercage = ws.workspaceMembers."hypercage".build;
          all = ws.allWorkspaceMembers;
        }
      );

      legacyPackages = forSystems (
        system:
        let
          pkgs = import nixpkgs { inherit system; };
          src = pkgs.lib.cleanSourceWith {
            src = ./.;
            filter =
              path: type:
              let
                base = builtins.baseNameOf path;
              in
              (pkgs.lib.cleanSourceFilter path type)
              && base != "target"
              && base != "result"
              && !(pkgs.lib.hasPrefix "result-" base);
          };
          ws =
            if system == "x86_64-linux" then
              unit2nix.lib.${system}.buildFromUnitGraph {
                inherit pkgs src;
                resolvedJson = ./build-plan.json;
              }
            else
              unit2nix.lib.${system}.buildFromUnitGraphAuto {
                inherit pkgs src;
                includeDev = true;
              };
        in
        {
          inherit ws;
          inherit (ws) workspaceMembers test clippy;
        }
      );

      checks = forSystems (
        system:
        let
          ws = self.legacyPackages.${system}.ws;
        in
        {
          clippy = ws.clippy.allWorkspaceMembers;
          test-hypercage-safety = ws.test.check."hypercage-safety";
          test-hypercage-x86-pt = ws.test.check."hypercage-x86-pt";
          test-hypercage-sys = ws.test.check."hypercage-sys";
          test-hypercage-abi = ws.test.check."hypercage-abi";
          test-hypercage-host-security = ws.test.check."hypercage-host-security";
          test-hypercage-fuse = ws.test.check."hypercage-fuse";
          test-hypercage-net = ws.test.check."hypercage-net";
          test-hypercage-uring = ws.test.check."hypercage-uring";
          test-hypercage-container = ws.test.check."hypercage-container";
          test-hypercage-android = ws.test.check."hypercage-android";
          test-hypercage-hvf = ws.test.check."hypercage-hvf";
          test-hypercage-kernel = ws.test.check."hypercage-kernel";
        }
      );

      devShells = forSystems (
        system:
        let
          pkgs = import nixpkgs { inherit system; };
        in
        {
          default = pkgs.mkShell {
            packages = with pkgs; [
              cargo
              rustc
              rustfmt
              clippy
              unit2nix.packages.${system}.default
            ];
          };
        }
      );
    };
}
