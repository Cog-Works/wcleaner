//! Translate only the read-only inventory grammar, never an operation command.
use std::ffi::OsString;

pub(super) fn translate(args: &mut Vec<OsString>) -> bool {
    if args
        .get(1)
        .is_some_and(|arg| arg.eq_ignore_ascii_case("/m"))
    {
        args.splice(1..1, ["inventory".into(), "list".into()]);
    }
    if !args.get(1).is_some_and(|arg| arg == "inventory")
        || !args.get(2).is_some_and(|arg| arg == "list")
    {
        return false;
    }

    let mut value_pending = false;
    for arg in args.iter_mut().skip(3) {
        if value_pending {
            value_pending = false;
            continue;
        }
        if arg == "--" {
            break;
        }
        if arg.eq_ignore_ascii_case("/m") {
            *arg = "--match-name".into();
            value_pending = true;
        } else if arg.eq_ignore_ascii_case("/i") {
            *arg = "--install-location".into();
        } else if arg.eq_ignore_ascii_case("/u") {
            *arg = "--uninstall-command".into();
        } else if arg.eq_ignore_ascii_case("/p") {
            *arg = "--interactive-page".into();
        } else if arg.eq_ignore_ascii_case("/help") || arg == "/?" {
            *arg = "--help".into();
        } else {
            value_pending = matches!(
                arg.to_str(),
                Some(
                    "--match-name"
                        | "--match"
                        | "--inventory-fixture"
                        | "--offset"
                        | "--limit"
                        | "--format"
                        | "--page-size"
                )
            );
        }
    }
    true
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn top_level_and_scoped_syntax_translate_identically() {
        for prefix in [vec!["cli"], vec!["cli", "inventory", "list"]] {
            let mut args: Vec<OsString> = prefix
                .into_iter()
                .chain(["/M", "π*?", "/I", "/u", "/P", "/help"])
                .map(Into::into)
                .collect();
            assert!(translate(&mut args));
            assert_eq!(
                args,
                [
                    "cli",
                    "inventory",
                    "list",
                    "--match-name",
                    "π*?",
                    "--install-location",
                    "--uninstall-command",
                    "--interactive-page",
                    "--help"
                ]
            );
        }
    }

    #[test]
    fn literal_switches_in_values_and_after_stop_are_not_rewritten() {
        for value in ["/m", "/i", "/u", "/p", "/?", "/help"] {
            let mut args: Vec<OsString> = [
                "cli",
                "/m",
                value,
                "--match",
                value,
                "--match-name",
                value,
                "--",
                value,
            ]
            .into_iter()
            .map(Into::into)
            .collect();
            assert!(translate(&mut args));
            assert_eq!(
                args,
                [
                    "cli",
                    "inventory",
                    "list",
                    "--match-name",
                    value,
                    "--match",
                    value,
                    "--match-name",
                    value,
                    "--",
                    value
                ]
            );
        }
    }

    #[test]
    fn never_translates_other_commands_or_assigns_meaning_to_bare_modifiers() {
        for command in ["/mu", "/u", "/p", "/export", "uninstall", "trace"] {
            let mut args: Vec<OsString> = ["cli", command, "/m", "/i"]
                .into_iter()
                .map(Into::into)
                .collect();
            let original = args.clone();
            assert!(!translate(&mut args));
            assert_eq!(args, original);
        }
    }
}
