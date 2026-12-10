use clap::{Parser, Subcommand};
use xtask::{
    NotImplemented, check_helm, check_helm_upgrade, check_nonce_durability, checkpoint_proxy, demo,
    gui_check_modes, image_notes, linux_checks, linux_docker, linux_selftest, log_lookup_gate,
    publish_winget, release_metadata, release_notes, release_version, rerun_no_runner, smoke,
    windows_imports,
};

/// The dev tooling of the repository.
#[derive(Parser)]
#[command(name = "xtask", version, about)]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    #[command(
        about = "Check that a release tag names both workspace versions, or derive the MSI ids"
    )]
    ReleaseVersion(release_version::Args),
    #[command(about = "Check that a Windows image links the C runtime statically")]
    WindowsImports(windows_imports::Args),
    #[command(about = "Write the package manager metadata of a release")]
    ReleaseMetadata(release_metadata::Args),
    #[command(about = "Attach the download table to a GitHub release")]
    ReleaseNotes(release_notes::Args),
    #[command(
        about = "Add the image digests to the release notes (env: TAG, GH_REPO, GATEWAY_DIGEST, WITNESS_DIGEST, GH_TOKEN)"
    )]
    ImageNotes(image_notes::Args),
    #[command(
        about = "Rerun a run whose only failure is a macOS job that never got a runner (env: RUN_ID, RUN_ATTEMPT, GH_TOKEN)"
    )]
    RerunNoRunner(rerun_no_runner::Args),
    #[command(about = "Open the winget-pkgs pull request of a stable release")]
    PublishWinget(publish_winget::Args),
    #[command(about = "Proxy the gateway and serve a fixed checkpoint note (for smoke and demo)")]
    CheckpointProxy(checkpoint_proxy::Args),
    #[command(about = "Run the log lookup migration gate (env: GATE_DIR)")]
    LogLookupGate(log_lookup_gate::Args),
    #[command(about = "Run the Linux container tests (env: PLATFORM, DISTROS, SYSTEMD)")]
    LinuxDocker(linux_docker::Args),
    #[command(about = "Smoke test a running gateway")]
    Smoke(smoke::Args),
    #[command(about = "Walk through the gateway demo (PAUSE=1 waits for Enter between steps)")]
    Demo(demo::Args),
    #[command(
        about = "Run the headless GUI check of the client in every mode (light and dark, 520 and 420 px, both languages)"
    )]
    GuiCheckModes(gui_check_modes::Args),
    #[command(
        about = "Check that the Helm chart refuses to render without its secrets (needs helm)"
    )]
    CheckHelm(check_helm::Args),
    #[command(
        about = "Check that a chart upgrade keeps the Postgres volume (needs kind, helm, kubectl)"
    )]
    CheckHelmUpgrade(check_helm_upgrade::Args),
    #[command(about = "Check nonce durability on a throwaway PostgreSQL container (needs docker)")]
    CheckNonceDurability(check_nonce_durability::Args),
    #[command(
        about = "Run the Linux checks in Ubuntu and Fedora containers (env: PLATFORM, LIMIT_MS)"
    )]
    LinuxChecks(linux_checks::Args),
    #[command(about = "Prove that linux-checks rejects wrong results and failed processes")]
    LinuxSelftest(linux_selftest::Args),
}

fn main() {
    let result = match Cli::parse().command {
        Command::ReleaseVersion(args) => release_version::run(args),
        Command::WindowsImports(args) => windows_imports::run(args),
        Command::ReleaseMetadata(args) => release_metadata::run(args),
        Command::ReleaseNotes(args) => release_notes::run(args),
        Command::ImageNotes(args) => image_notes::run(args),
        Command::RerunNoRunner(args) => rerun_no_runner::run(args),
        Command::PublishWinget(args) => publish_winget::run(args),
        Command::CheckpointProxy(args) => checkpoint_proxy::run(args),
        Command::LogLookupGate(args) => log_lookup_gate::run(args),
        Command::LinuxDocker(args) => linux_docker::run(args),
        Command::Smoke(args) => smoke::run(args),
        Command::Demo(args) => demo::run(args),
        Command::GuiCheckModes(args) => gui_check_modes::run(args),
        Command::CheckHelm(args) => check_helm::run(args),
        Command::CheckHelmUpgrade(args) => check_helm_upgrade::run(args),
        Command::CheckNonceDurability(args) => check_nonce_durability::run(args),
        Command::LinuxChecks(args) => linux_checks::run(args),
        Command::LinuxSelftest(args) => linux_selftest::run(args),
    };
    if let Err(error) = result {
        if error.is::<NotImplemented>() {
            eprintln!("{error}");
            std::process::exit(2);
        }
        eprintln!("error: {error:#}");
        std::process::exit(1);
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn the_command_line_is_well_formed() {
        use clap::CommandFactory;
        super::Cli::command().debug_assert();
    }
}
