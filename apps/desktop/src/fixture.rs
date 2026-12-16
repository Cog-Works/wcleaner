use std::sync::OnceLock;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Fixture {
    Tree,
    Inventory(usize),
}

static FIXTURE: OnceLock<Option<Fixture>> = OnceLock::new();
const MAX_FIXTURE_ROWS: usize = 100_000;

pub fn initialize() -> Result<(), String> {
    let mode = parse(std::env::args().skip(1))?;
    FIXTURE
        .set(mode)
        .map_err(|_| "fixture mode already configured".to_string())
}

pub fn current() -> Option<Fixture> {
    FIXTURE.get().copied().flatten()
}

/// Laziness is essential here: defaults must not follow an attempted read
/// of settings, the upgrade marker or an operation-capable handle.
pub fn live<T: Default>(action: impl FnOnce() -> T) -> T {
    live_for(current(), action)
}

fn live_for<T: Default>(fixture: Option<Fixture>, action: impl FnOnce() -> T) -> T {
    if fixture.is_none() {
        action()
    } else {
        T::default()
    }
}

/// Keep live discovery in a closure, including on refresh. A tree has no inventory.
pub fn inventory<T>(
    mode: Option<Fixture>,
    discover: impl FnOnce() -> T,
    generate: impl FnOnce(usize) -> T,
) -> Option<T> {
    match mode {
        None => Some(discover()),
        Some(Fixture::Inventory(rows)) => Some(generate(rows)),
        Some(Fixture::Tree) => None,
    }
}

fn parse(args: impl IntoIterator<Item = impl AsRef<str>>) -> Result<Option<Fixture>, String> {
    let mut mode = None;
    let mut picker = false;
    let mut args = args.into_iter();
    while let Some(arg) = args.next() {
        let arg = arg.as_ref();
        if matches!(arg, "--programs-search" | "--autoruns-search") {
            // A program's display name is data, not a fixture selector.
            args.next();
            continue;
        }
        let candidate = if arg == "--fixture-tree" {
            Fixture::Tree
        } else if let Some(value) = arg.strip_prefix("--fixture-rows=") {
            let count = value
                .parse::<usize>()
                .ok()
                .filter(|count| (1..=MAX_FIXTURE_ROWS).contains(count))
                .ok_or_else(|| "fixture row count must be 1..=100000".to_string())?;
            Fixture::Inventory(count)
        } else if arg.starts_with("--fixture") {
            return Err("unknown or malformed fixture selector".into());
        } else {
            picker |= arg == "--picker";
            continue;
        };
        if mode.replace(candidate).is_some() {
            return Err("choose exactly one fixture selector".into());
        }
    }
    if picker && mode.is_some() {
        return Err("fixture selectors cannot be combined with --picker".into());
    }
    Ok(mode)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn live_state_is_lazy_and_never_consulted_by_either_fixture() {
        for mode in [Fixture::Tree, Fixture::Inventory(10_000)] {
            let marker: Option<String> = live_for(Some(mode), || panic!("read update marker"));
            let settings: String = live_for(Some(mode), || panic!("read settings"));
            let executor: Option<()> = live_for(Some(mode), || panic!("opened executor"));
            assert_eq!((marker, settings, executor), (None, String::new(), None));
        }
        assert_eq!(live_for(None, || Some("normal")), Some("normal"));
    }

    #[test]
    fn only_a_live_session_can_discover_real_programs() {
        let forbidden = || -> usize { panic!("unexpected live discovery") };
        assert_eq!(
            inventory(None, || 42, |_| panic!("fixture on live route")),
            Some(42)
        );
        assert_eq!(
            inventory(parse(["--fixture-tree"]).unwrap(), forbidden, |_| panic!(
                "inventory in tree"
            )),
            None
        );
        let rows = parse(["--smoke-test", "--fixture-rows=10000"]).unwrap();
        assert_eq!(inventory(rows, forbidden, |count| count), Some(10_000));
    }

    #[test]
    fn fixture_modes_are_explicit_and_bounded() {
        assert_eq!(parse(std::iter::empty::<String>()), Ok(None));
        assert_eq!(parse(["--picker"]), Ok(None));
        assert_eq!(parse(["--programs-search", "--fixture-tree"]), Ok(None));
        assert_eq!(parse(["--autoruns-search", "--fixture-rows=1"]), Ok(None));
        assert_eq!(parse(["--smoke-test"]), Ok(None));
        assert_eq!(parse(["--fixture-tree"]), Ok(Some(Fixture::Tree)));
        assert_eq!(
            parse(["--smoke-test", "--fixture-rows=10000"]),
            Ok(Some(Fixture::Inventory(10_000)))
        );
        for invalid in [
            "--fixture",
            "--fixture-rows",
            "--fixture-rows=",
            "--fixture-rows=0",
            "--fixture-rows=100001",
            "--fixture-rows=xyz",
            "--fixture-unknown",
        ] {
            assert!(parse([invalid]).is_err(), "{invalid}");
        }
        assert!(parse(["--fixture-tree", "--fixture-rows=1"]).is_err());
        assert!(parse(["--fixture-tree", "--fixture-tree"]).is_err());
        assert!(parse(["--fixture-rows=1", "--picker"]).is_err());
        assert!(parse(["--picker", "--fixture-tree"]).is_err());
    }
}
