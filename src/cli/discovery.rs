//! Use the compiled command tree so feature-gated actions, defaults and options stay in sync.
use super::Cli;
use agent_first_data::cli::{CliHelp, CliShape, CliValue};
use clap::{Command, CommandFactory};

// Existing operational scripts can also invoke an action directly. Only the
// canonical tree is advertised in help and shell completions.
const GROUPS: &[(&str, &str, &[&str])] = &[
    (
        "vault",
        "Create, open, seal and recover vaults",
        &[
            "init",
            "open",
            "unlock",
            "seal",
            "unseal",
            "join",
            "pair",
            "recovery",
            "set-up-recovery-key",
            "change-password",
            "reset-password",
        ],
    ),
    (
        "file",
        "Read, write, transfer and inspect files",
        &[
            "list",
            "find",
            "read",
            "write",
            "put",
            "get",
            "copy",
            "move",
            "delete",
            "mkdir",
            "rmdir",
            "attr",
            "du",
            "diff",
            "export",
            "local-only",
        ],
    ),
    (
        "device",
        "Manage this device’s role and local availability",
        &["role", "pin", "safe-to-remove"],
    ),
    (
        "storage",
        "Configure stores and full replicas",
        &["store", "full-storage"],
    ),
    (
        "version",
        "Manage versions and retention",
        &["history", "conflicts", "trash", "retention", "retirements"],
    ),
    (
        "admin",
        "Manage policy, audit and maintenance",
        &[
            "audit",
            "policy",
            "maintenance",
            "fsck",
            "refresh-description",
        ],
    ),
];

pub fn invocation(matches: &clap::ArgMatches) -> &clap::ArgMatches {
    match matches.subcommand() {
        Some((name, child)) if GROUPS.iter().any(|g| g.0 == name) => child,
        _ => matches,
    }
}

pub fn command() -> Command {
    let original = Cli::command();
    let mut root = original
        .clone()
        .disable_help_subcommand(true)
        .arg(
            clap::Arg::new("docs")
                .long("docs")
                .action(clap::ArgAction::HelpLong)
                .help("Print the Markdown command reference"),
        )
        .mut_subcommands(|cmd| {
            let grouped = GROUPS.iter().any(|g| g.2.contains(&cmd.get_name()));
            cmd.hide(grouped)
        });
    for &(group, about, actions) in GROUPS {
        let children = actions
            .iter()
            .filter_map(|action| original.find_subcommand(*action).cloned());
        root = root.subcommand(
            Command::new(group)
                .about(about)
                .subcommand_required(true)
                .arg_required_else_help(true)
                .subcommands(children),
        );
    }
    root.subcommand(
        Command::new("help")
            .about("Describe a command and its arguments as AFDATA help v2")
            .arg(clap::Arg::new("path").num_args(0..).value_name("COMMAND")),
    )
}

/// Clap has already selected its help action. Resolve the path and typed
/// global options without requiring any missing domain operands.
pub fn requested_help() -> u8 {
    use agent_first_data::{OutputFormat, cli::OutputTo};
    let parsed = command()
        .disable_help_flag(true)
        .ignore_errors(true)
        .arg(
            clap::Arg::new("machine_help")
                .long("help")
                .global(true)
                .action(clap::ArgAction::SetTrue),
        )
        .try_get_matches();
    let Ok(matches) = parsed else {
        return crate::reporting::failure("invalid_argument", "Invalid help request", 2);
    };
    let mut path = Vec::new();
    let mut cursor = &matches;
    while let Some((name, child)) = cursor.subcommand() {
        path.push(name.to_owned());
        cursor = child;
    }
    if let Some((group, _, _)) = GROUPS.iter().find(|g| {
        path.first()
            .is_some_and(|action| g.2.contains(&action.as_str()))
    }) {
        path.insert(0, group.to_string());
    }
    crate::reporting::start(
        matches
            .get_one::<OutputFormat>("output")
            .copied()
            .unwrap_or(OutputFormat::Json),
        matches
            .get_one::<OutputTo>("output_to")
            .copied()
            .unwrap_or(OutputTo::Split),
        "help".to_owned(),
    );
    emit_help(&path)
}

pub fn emit_help(path: &[String]) -> u8 {
    match help(path) {
        Some(model) => crate::reporting::terminal(
            agent_first_data::json_result(serde_json::json!({"code":"help","help":model})).build(),
        ),
        None => crate::reporting::failure("unknown_command", "Unknown help path", 2),
    }
}

pub fn docs() -> std::io::Result<()> {
    use std::io::Write;
    let mut out = std::io::stdout().lock();
    writeln!(out, "# CipherFS command reference")?;
    let mut pending = vec![Vec::<String>::new()];
    while let Some(path) = pending.pop() {
        let Some(model) = help(&path) else { continue };
        writeln!(out, "\n## `{}`\n", model.command_path)?;
        if let Some(about) = model.about {
            writeln!(out, "{about}\n")?;
        }
        for shape in model.shapes {
            writeln!(out, "`{}`\n", shape.usage)?;
        }
        for (arg, note) in model.notes {
            writeln!(out, "- `{arg}` {note}")?;
        }
        for child in model.subcommands.into_iter().rev() {
            let mut nested = path.clone();
            nested.push(child);
            pending.push(nested);
        }
    }
    out.flush()
}

pub fn help(path: &[String]) -> Option<CliHelp> {
    let mut root = command();
    root.build();
    let mut cmd = &root;
    let mut name = root.get_name().to_owned();
    for part in path {
        cmd = cmd.find_subcommand(part)?;
        if cmd.is_hide_set() {
            return None;
        }
        name.push(' ');
        name.push_str(cmd.get_name());
    }
    let mut model = CliHelp {
        schema: agent_first_data::cli::CLI_HELP_SCHEMA.into(),
        command_path: name.clone(),
        about: cmd.get_about().map(|a| a.to_string().replace('\n', " ")),
        subcommands: cmd
            .get_subcommands()
            .filter(|c| !c.is_hide_set())
            .map(|c| c.get_name().to_owned())
            .collect(),
        shapes: vec![],
        options: vec![],
        notes: Default::default(),
        defaults: Default::default(),
    };
    let raw = matches!(
        path.last().map(String::as_str),
        Some("read" | "completion" | "set-up-recovery-key")
    ) || path.iter().any(|s| s == "pair")
        || matches!(
            path.join(" ").as_str(),
            "file attr get" | "object get" | "vault recovery rotate"
        );
    let action = path.join(" ");
    let mut tokens = Vec::new();
    for arg in cmd.get_arguments().filter(|a| !a.is_hide_set()) {
        let key = arg
            .get_long()
            .map_or_else(|| arg.get_id().to_string(), |long| format!("--{long}"));
        if raw && matches!(key.as_str(), "--output" | "--output-to") {
            continue;
        }
        if key == "--help"
            || key == "--docs"
            || key == "--version" && arg.get_id() == "version" && !arg.get_action().takes_values()
        {
            continue;
        }
        let mut text = arg
            .get_help()
            .map(|h| h.to_string())
            .unwrap_or_else(|| key.replace('-', " ").trim().to_owned());
        let mut choices: Vec<_> = arg
            .get_possible_values()
            .into_iter()
            .filter(|v| !v.is_hide_set())
            .map(|v| v.get_name().to_owned())
            .collect();
        match key.as_str() {
            "--output" => choices = vec!["json".into(), "yaml".into(), "plain".into()],
            "--output-to" => choices = vec!["split".into(), "stdout".into(), "stderr".into()],
            _ => {}
        }
        if !choices.is_empty() {
            text.push_str(&format!(" ({})", choices.join("|")));
        }
        if key == "--target" && action == "file get" {
            text.push_str(". Omit output options for stdout.");
        }
        if key == "--version" && action == "version conflicts show" {
            text.push_str(". Omit output options for raw bytes.");
        }
        if key == "--recovery-key-path" {
            text.push_str(". Required with output options.");
        }
        model.notes.insert(key.clone(), text);
        if let [value] = arg.get_default_values() {
            let value = value.to_string_lossy();
            let default = if arg.get_action().takes_values() {
                CliValue::String(value.into_owned())
            } else {
                CliValue::Bool(value == "true")
            };
            model.defaults.insert(key.clone(), default);
        }
        let mut token = key.clone();
        if arg.get_action().takes_values() {
            let values = choices.join("|");
            let label = arg
                .get_value_names()
                .and_then(|names| names.first())
                .map_or("VALUE", |v| v.as_str());
            let label = if values.is_empty() { label } else { &values };
            if arg.is_positional() {
                token = format!("<{label}>");
            } else {
                token.push_str(&format!(" <{label}>"));
            }
            if matches!(arg.get_action(), clap::ArgAction::Append)
                || arg.get_num_args().is_some_and(|n| n.max_values() > 1)
            {
                token.push_str("...");
            }
        }
        tokens.push((key, token, arg.is_required_set()));
    }
    if !cmd.is_subcommand_required_set() {
        let mut shape = |id: &str, required: &[&str], excluded: &[&str]| {
            let mut usage = vec![name.clone()];
            for (key, token, mandatory) in &tokens {
                if excluded.contains(&key.as_str()) {
                    continue;
                }
                usage.push(if *mandatory || required.contains(&key.as_str()) {
                    token.clone()
                } else {
                    format!("[{token}]")
                });
            }
            model.shapes.push(CliShape {
                id: id.into(),
                about: None,
                usage: usage.join(" "),
                defaults: Default::default(),
            });
        };
        match action.as_str() {
            "version conflicts show" => {
                shape("heads", &[], &["--version"]);
                shape("content", &["--version"], &["--output", "--output-to"]);
            }
            "stats" => {
                shape("window", &[], &["--cumulative"]);
                shape(
                    "cumulative",
                    &["--cumulative"],
                    &["--samples-count", "--interval-s"],
                );
            }
            "admin refresh-description" => {
                shape("vault", &["--vault"], &["--store"]);
                shape("store", &["--store"], &["--vault"]);
            }
            "file attr set" => {
                shape("text", &["--value"], &["--value-hex"]);
                shape("hex", &["--value-hex"], &["--value"]);
            }
            "version history purge" => {
                shape("path", &["--path"], &["--version"]);
                shape("version", &["--version"], &["--path"]);
            }
            "admin fsck" => {
                shape(
                    "verify",
                    &[],
                    &[
                        "--repair-references",
                        "--max-occurrences-count",
                        "--restart",
                    ],
                );
                shape("repair", &["--repair-references"], &["--verify-data"]);
            }
            "storage store add s3" => {
                shape(
                    "default",
                    &[],
                    &["--credential-source", "--credential-name"],
                );
                shape("named", &["--credential-source", "--credential-name"], &[]);
            }
            "serve" => {
                shape(
                    "config",
                    &["--config"],
                    &[
                        "--vault",
                        "--listen-address",
                        "--tls-certificate",
                        "--tls-private-key",
                    ],
                );
                shape(
                    "vault",
                    &["--vault"],
                    &["--config", "--tls-certificate", "--tls-private-key"],
                );
                shape(
                    "tls",
                    &[
                        "--vault",
                        "--listen-address",
                        "--tls-certificate",
                        "--tls-private-key",
                    ],
                    &["--config"],
                );
            }
            "vault init" => {
                shape(
                    "local",
                    &[],
                    &[
                        "--config",
                        "--vault-name",
                        "--copies-count",
                        "--full-storage-volume",
                    ],
                );
                shape(
                    "replicated",
                    &["--full-storage-volume"],
                    &["--config", "--vault-name"],
                );
                #[cfg(feature = "serve")]
                shape(
                    "configured",
                    &["--config", "--vault-name"],
                    &["--path", "--copies-count", "--full-storage-volume"],
                );
            }
            _ => shape("run", &[], &[]),
        }
    }
    Some(model)
}

#[cfg(test)]
mod tests {
    use super::*;
    use clap::FromArgMatches;

    #[test]
    fn afdata_groups_dispatch_and_preserve_global_options() {
        command().debug_assert();
        let matches = command()
            .try_get_matches_from([
                "cipherfs",
                "--output",
                "json",
                "file",
                "list",
                "--vault",
                "v",
                "--output-to",
                "stdout",
            ])
            .unwrap();
        let cli = Cli::from_arg_matches(invocation(&matches)).unwrap();
        assert_eq!(cli.output, Some(agent_first_data::OutputFormat::Json));
        assert_eq!(cli.output_to, Some(agent_first_data::cli::OutputTo::Stdout));
        assert!(matches!(cli.command, crate::Commands::List { .. }));
    }

    #[test]
    fn afdata_help_exposes_distinct_shapes_and_no_raw_format_flags() {
        let stats = help(&["stats".into()]).unwrap();
        assert_eq!(stats.shapes.len(), 2);
        assert!(!stats.shapes[1].usage.contains("--interval-s"));
        let read = help(&["file".into(), "read".into()]).unwrap();
        assert!(!read.notes.contains_key("--output"));
        assert!(read.notes.contains_key("--length-bytes"));
        assert!(help(&["unknown".into()]).is_none());
    }
}
