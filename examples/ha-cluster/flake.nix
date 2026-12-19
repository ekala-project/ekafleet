{
  description = "ekafleet: a three-server HA cluster with two workers";

  inputs = {
    ekafleet.url = "github:ekala-project/ekafleet";
    nixpkgs.follows = "ekafleet/nixpkgs";
  };

  outputs =
    { ekafleet, nixpkgs, ... }:
    let
      system = "x86_64-linux";
      pkgs = nixpkgs.legacyPackages.${system};
      cluster = import ./cluster.nix;
    in
    {
      # What `ekafleet apply --flake .` deploys, checked against the fleet
      # schema.
      fleet = ekafleet.lib.evalFleet {
        inherit (nixpkgs) lib;
        userConfig = (import ./fleet.nix { inherit pkgs; }).fleet;
      };

      # Import these into the machines' own NixOS configurations, next to
      # their hardware configuration, with matching host names.
      nixosModules = {
        server = {
          imports = [
            ekafleet.nixosModules.default
            (import ./hosts/server.nix cluster)
          ];
          nixpkgs.overlays = [ ekafleet.overlays.default ];
        };
        worker = {
          imports = [
            ekafleet.nixosModules.default
            (import ./hosts/worker.nix cluster)
          ];
          nixpkgs.overlays = [ ekafleet.overlays.default ];
        };
      };
    };
}
