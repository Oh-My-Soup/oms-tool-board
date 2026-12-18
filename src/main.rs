//! `oms-tool-board` — Standalone confined Protobuf stdio RPC server binary hosting
//! both `board` (`BoardToolExecutor`) and `beads` (`BeadsToolExecutor`)
//! (RFC-0001 v5 §4.2, §4.3, §4.4 Slot 3, §7 Phase 3).

#![forbid(unsafe_code)]

use oms_contracts::ConnectionEpoch;
use oms_tool_board::{
    serve_tool_stdio, AgentCredentials, GovernancePackConfig, GovernancePackRouter,
};
use std::env;
use std::path::PathBuf;
use std::process::ExitCode;
use std::time::Duration;

struct CliOptions {
    connection_epoch: ConnectionEpoch,
    workspace_dir: PathBuf,
    board_db_path: Option<PathBuf>,
    moderator_public_keys: Vec<String>,
}

fn parse_epoch(raw: &str) -> Result<ConnectionEpoch, String> {
    let val: u64 = raw
        .parse()
        .map_err(|e| format!("invalid --connection-epoch `{raw}`: {e}"))?;
    if val == 0 {
        return Err("--connection-epoch must be >= 1".to_owned());
    }
    Ok(ConnectionEpoch::new(val))
}

fn parse_mod_seed(raw: &str) -> Result<String, String> {
    let (name, seed) = raw
        .split_once(':')
        .unwrap_or(("mod", raw));
    let creds = AgentCredentials::from_seed(name, seed)
        .map_err(|e| format!("invalid --moderator-seed: {e}"))?;
    Ok(creds.public_key_hex())
}

fn parse_cli_args<I>(args: I) -> Result<CliOptions, String>
where
    I: IntoIterator<Item = String>,
{
    let mut iter = args.into_iter().skip(1);
    let mut connection_epoch = ConnectionEpoch::initial();
    let mut workspace_dir: Option<PathBuf> = None;
    let mut board_db_path: Option<PathBuf> = None;
    let mut moderator_public_keys = Vec::new();

    while let Some(arg) = iter.next() {
        if arg == "--connection-epoch" {
            let val = iter
                .next()
                .ok_or_else(|| "missing value for --connection-epoch".to_owned())?;
            connection_epoch = parse_epoch(&val)?;
        } else if let Some(val) = arg.strip_prefix("--connection-epoch=") {
            connection_epoch = parse_epoch(val)?;
        } else if arg == "--workspace-dir" {
            let val = iter
                .next()
                .ok_or_else(|| "missing value for --workspace-dir".to_owned())?;
            workspace_dir = Some(PathBuf::from(val));
        } else if let Some(val) = arg.strip_prefix("--workspace-dir=") {
            workspace_dir = Some(PathBuf::from(val));
        } else if arg == "--board-db" {
            let val = iter
                .next()
                .ok_or_else(|| "missing value for --board-db".to_owned())?;
            board_db_path = Some(PathBuf::from(val));
        } else if let Some(val) = arg.strip_prefix("--board-db=") {
            board_db_path = Some(PathBuf::from(val));
        } else if arg == "--moderator-pubkey" {
            let val = iter
                .next()
                .ok_or_else(|| "missing value for --moderator-pubkey".to_owned())?;
            moderator_public_keys.push(val);
        } else if let Some(val) = arg.strip_prefix("--moderator-pubkey=") {
            moderator_public_keys.push(val.to_owned());
        } else if arg == "--moderator-seed" {
            let val = iter
                .next()
                .ok_or_else(|| "missing value for --moderator-seed".to_owned())?;
            moderator_public_keys.push(parse_mod_seed(&val)?);
        } else if let Some(val) = arg.strip_prefix("--moderator-seed=") {
            moderator_public_keys.push(parse_mod_seed(val)?);
        } else if arg == "--confined" {
            // Accepted for explicit OS-confined launch compatibility.
        } else {
            return Err(format!("unknown argument `{arg}`"));
        }
    }

    let workspace_dir = match workspace_dir {
        Some(dir) => dir,
        None => env::current_dir()
            .map_err(|e| format!("failed to determine current directory: {e}"))?,
    };

    Ok(CliOptions {
        connection_epoch,
        workspace_dir,
        board_db_path,
        moderator_public_keys,
    })
}

fn main() -> ExitCode {
    let opts = match parse_cli_args(env::args()) {
        Ok(o) => o,
        Err(msg) => {
            eprintln!("oms-tool-board: {msg}");
            return ExitCode::from(2);
        }
    };

    let mut config = GovernancePackConfig::new(opts.workspace_dir);
    if let Some(db_path) = opts.board_db_path {
        config = config.with_board_db_path(db_path);
    }
    for pk in opts.moderator_public_keys {
        config = config.with_moderator_public_key(pk);
    }

    let router = match GovernancePackRouter::new(config) {
        Ok(r) => r,
        Err(err) => {
            eprintln!("oms-tool-board: failed to initialize GovernancePackRouter: {err}");
            return ExitCode::FAILURE;
        }
    };

    let rt = match tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
    {
        Ok(rt) => rt,
        Err(err) => {
            eprintln!("oms-tool-board: failed to build Tokio current_thread runtime: {err}");
            return ExitCode::FAILURE;
        }
    };

    let result = rt.block_on(serve_tool_stdio(&router, opts.connection_epoch));
    rt.shutdown_timeout(Duration::from_millis(250));

    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(err) => {
            eprintln!("oms-tool-board: RPC server exited with error: {err}");
            ExitCode::FAILURE
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn args(list: &[&str]) -> Vec<String> {
        list.iter().map(|s| (*s).to_owned()).collect()
    }

    #[test]
    fn cli_arg_parsing_handles_epochs_paths_moderator_flags_and_errors() {
        let opts = parse_cli_args(args(&[
            "oms-tool-board",
            "--connection-epoch=9",
            "--workspace-dir",
            "/tmp/ws",
            "--board-db=/tmp/ws/custom.sqlite",
            "--moderator-seed=govmod:secret-seed",
            "--confined",
        ]))
        .expect("valid CLI args");

        assert_eq!(opts.connection_epoch, ConnectionEpoch::new(9));
        assert_eq!(opts.workspace_dir, PathBuf::from("/tmp/ws"));
        assert_eq!(
            opts.board_db_path,
            Some(PathBuf::from("/tmp/ws/custom.sqlite"))
        );
        assert_eq!(opts.moderator_public_keys.len(), 1);

        assert!(parse_cli_args(args(&["oms-tool-board", "--connection-epoch", "0"])).is_err());
        assert!(parse_cli_args(args(&["oms-tool-board", "--unknown-flag"])).is_err());
    }
}
