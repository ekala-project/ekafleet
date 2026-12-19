# Option references generated from the NixOS module and the fleet schema,
# as CommonMark for the mdBook (docs-src/reference/generated/).
#
#   docs    the generated pages (`nix build .#options-docs`)
#   check   fails when the committed pages differ from them
#   update  copies them into docs-src (`nix run .#update-options-docs`)
{ pkgs, lib }:

let
  repo = "https://github.com/ekala-project/ekafleet/blob/master";
  root = toString ../.;
  generatedDir = "docs-src/reference/generated";

  # Declarations as repository paths linking to GitHub, not store paths.
  transformOptions =
    opt:
    opt
    // {
      declarations = map (
        decl:
        let
          path = lib.removePrefix "${root}/" (toString decl);
        in
        {
          name = path;
          url = "${repo}/${path}";
        }
      ) opt.declarations;
    };

  nixosOptions =
    (lib.evalModules {
      specialArgs = { inherit pkgs; };
      modules = [
        ./module.nix
        # Only the options are documented; the NixOS options the module's
        # config sets are not declared here.
        { _module.check = false; }
      ];
    }).options;

  fleetOptions =
    (lib.evalModules {
      modules = [
        (lib.setDefaultModuleLocation ./lib/fleet-module.nix (
          import ./lib/fleet-module.nix { inherit lib; }
        ))
      ];
    }).options;

  commonMark =
    {
      options,
      # Whether an option without a description fails the build.
      strict ? true,
    }:
    (pkgs.nixosOptionsDoc {
      inherit options transformOptions;
      warningsAreErrors = strict;
    }).optionsCommonMark;

  pages = {
    "nixos-options.md" = {
      title = "NixOS Module Options";
      source = "nix/module.nix";
      intro = ''
        Every option of the NixOS module (`services.ekafleet.*`). The
        [NixOS Module](../nixos-module.md) page explains how they fit
        together.
      '';
      options = commonMark { options = { inherit (nixosOptions) services; }; };
    };
    "fleet-options.md" = {
      title = "Fleet Configuration Options";
      source = "nix/lib/fleet-module.nix";
      intro = ''
        Every option of the typed fleet configuration (`fleet.*`), as checked
        by `ekafleet.lib.evalFleet`. The
        [Fleet Configuration](../fleet-config.md) page explains how they fit
        together.
      '';
      # Many schema options have no description yet (fleet-config.md
      # describes them); they are listed with their types and defaults.
      options = commonMark {
        options = { inherit (fleetOptions) fleet; };
        strict = false;
      };
    };
  };

  page =
    name:
    {
      title,
      source,
      intro,
      options,
    }:
    pkgs.runCommand name { } ''
      {
        printf '# %s\n\n' ${lib.escapeShellArg title}
        printf '<!-- Generated from %s by `nix run .#update-options-docs`. Do not edit. -->\n\n' ${lib.escapeShellArg source}
        printf '%s\n' ${lib.escapeShellArg intro}
        cat ${options}
      } > $out
    '';

  docs = pkgs.linkFarm "ekafleet-options-docs" (lib.mapAttrs page pages);
in
{
  inherit docs;

  check = pkgs.runCommand "ekafleet-options-docs-current" { } ''
    ${lib.concatMapStrings (name: ''
      if ! diff -u ${../. + "/${generatedDir}/${name}"} ${docs}/${name}; then
        echo "${generatedDir}/${name} is stale: run 'nix run .#update-options-docs'" >&2
        exit 1
      fi
    '') (lib.attrNames pages)}
    touch $out
  '';

  update = pkgs.writeShellApplication {
    name = "update-options-docs";
    text = ''
      if [ ! -f flake.nix ] || [ ! -d ${generatedDir} ]; then
        echo "run from the root of the ekafleet repository" >&2
        exit 1
      fi
      ${lib.concatMapStrings (name: ''
        install -m 0644 ${docs}/${name} ${generatedDir}/${name}
      '') (lib.attrNames pages)}
      echo "updated ${generatedDir}"
    '';
  };
}
