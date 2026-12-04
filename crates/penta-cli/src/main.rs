//! Native `penta` CLI entry point.

use std::env;
use std::path::PathBuf;
use std::process::ExitCode;

use penta_core::init_workspace;
use penta_lab::STARTER_LABS;

const VERSION: &str = env!("CARGO_PKG_VERSION");

fn print_help() {
    println!(
        "penta {VERSION} — Zero-bloat, learn-while-testing AI red-team workspace\n\n\
         USAGE:\n  \
           penta init <dir> [--scope <host>...]   Initialize a portable engagement workspace\n  \
           penta lab list                         List built-in 1-click legal practice labs\n  \
           penta version                          Print version\n  \
           penta help                             Show this help message\n"
    );
}

fn run(args: &[String]) -> Result<(), String> {
    let Some(cmd) = args.first().map(String::as_str) else {
        print_help();
        return Ok(());
    };

    match cmd {
        "help" | "-h" | "--help" => {
            print_help();
            Ok(())
        }
        "version" | "-V" | "--version" => {
            println!("penta {VERSION}");
            Ok(())
        }
        "init" => {
            let dir = args
                .get(1)
                .ok_or_else(|| "usage: penta init <dir> [--scope <host>...]".to_string())?;
            let mut scopes = Vec::new();
            let mut i = 2;
            while i < args.len() {
                if args[i] == "--scope" {
                    let host = args
                        .get(i + 1)
                        .ok_or_else(|| "--scope requires a host value".to_string())?;
                    scopes.push(host.clone());
                    i += 2;
                } else {
                    return Err(format!("unknown argument: {}", args[i]));
                }
            }
            let path = PathBuf::from(dir);
            let name = path
                .file_name()
                .and_then(|n| n.to_str())
                .unwrap_or("workspace");
            let layout = init_workspace(&path, name, &scopes).map_err(|e| e.to_string())?;
            println!("Initialized Penta workspace at {}", layout.root.display());
            println!("  config: {}", layout.config_file.display());
            println!("  notes:  {}", layout.notes_file.display());
            Ok(())
        }
        "lab" => match args.get(1).map(String::as_str) {
            Some("list") | None => {
                println!("Built-in loopback practice labs (zero Docker required):");
                for lab in STARTER_LABS {
                    println!(
                        "  {:<14} [{}] {} ({})",
                        lab.id, lab.difficulty, lab.title, lab.vuln_class
                    );
                }
                Ok(())
            }
            Some(other) => Err(format!("unknown lab subcommand: {other}")),
        },
        other => Err(format!("unknown command '{other}'. Run `penta help`.")),
    }
}

fn main() -> ExitCode {
    let args: Vec<String> = env::args().skip(1).collect();
    match run(&args) {
        Ok(()) => ExitCode::SUCCESS,
        Err(msg) => {
            eprintln!("error: {msg}");
            ExitCode::FAILURE
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cli_handles_version_and_lab_list() {
        assert!(run(&["version".to_string()]).is_ok());
        assert!(run(&["lab".to_string(), "list".to_string()]).is_ok());
    }

    #[test]
    fn cli_rejects_unknown_command() {
        assert!(run(&["unknown".to_string()]).is_err());
    }
}
