//! `rov-check` command-line interface.

use std::fs::File;
use std::io::{self, BufRead, BufReader, IsTerminal, Write};
use std::path::{Path, PathBuf};
use std::process::ExitCode;

use clap::{Args, Parser, Subcommand, ValueEnum};
use rov_check::{
    lint_roas, AsPath, Asn, AspaState, AspaVerifier, Direction, Entry, Prefix, Route, RouteReader,
    RovState, Severity, Validation, Validator, VrpSet,
};

/// Exit status for "the check found a problem".
const EXIT_FAIL: u8 = 1;
/// Exit status for usage, input and network errors.
const EXIT_ERROR: u8 = 2;

#[derive(Parser)]
#[command(
    name = "rov-check",
    version,
    about = "Check BGP announcements against RPKI VRP data (RFC 6811, RFC 9319, ASPA)"
)]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Validate (prefix, origin AS) pairs: Valid, Invalid or NotFound (RFC 6811).
    ///
    /// Routes come from the PREFIX ORIGIN arguments, from --input, or from
    /// standard input. Input lines may be "PREFIX ASN", `bgpdump -m` lines or
    /// BIRD `show route` lines.
    Validate(ValidateArgs),
    /// Check the ROAs of one AS against best practice (RFC 9319).
    ///
    /// Reports loose maxLength, ROAs for unannounced space, redundant ROAs,
    /// overlapping AS0 ROAs and, given --announcements, announcements that
    /// would be Invalid or NotFound.
    LintRoas(LintArgs),
    /// Verify an AS path with the ASPA objects in the VRP JSON
    /// (draft-ietf-sidrops-aspa-verification-34).
    Aspa(AspaArgs),
}

#[derive(Args)]
#[group(required = true, multiple = false)]
struct Source {
    /// VRP JSON file exported by Routinator or rpki-client.
    #[arg(long, value_name = "FILE")]
    vrps: Option<PathBuf>,
    /// Download VRP JSON, e.g. from a validator's /json endpoint.
    #[arg(long, value_name = "URL")]
    url: Option<String>,
}

#[derive(Clone, Copy, PartialEq, Eq, ValueEnum)]
enum Format {
    Text,
    Json,
    Csv,
}

#[derive(Clone, Copy, PartialEq, Eq, ValueEnum)]
enum FailOn {
    /// Exit 1 if any route is Invalid.
    Invalid,
    /// Exit 1 if any route is Invalid or NotFound.
    NotFound,
    /// Always exit 0 when the check ran.
    Never,
}

#[derive(Args)]
struct ValidateArgs {
    #[command(flatten)]
    source: Source,
    /// Prefix to validate, e.g. 192.0.2.0/24.
    #[arg(requires = "origin")]
    prefix: Option<Prefix>,
    /// Origin AS of PREFIX, e.g. AS64496.
    origin: Option<Asn>,
    /// Read routes from FILE ("-" for standard input).
    #[arg(short, long, value_name = "FILE", conflicts_with = "prefix")]
    input: Option<PathBuf>,
    /// Output format.
    #[arg(short, long, value_enum, default_value_t = Format::Text)]
    format: Format,
    /// Which result makes the exit status 1.
    #[arg(long, value_enum, default_value_t = FailOn::Invalid)]
    fail_on: FailOn,
    /// Skip unparsable input lines (with a warning) instead of stopping.
    #[arg(long)]
    skip_invalid: bool,
    /// List all covering VRPs in text output.
    #[arg(short, long)]
    verbose: bool,
}

/// A failure that ends the program with [`EXIT_ERROR`].
struct CliError(String);

impl<E: std::fmt::Display> From<E> for CliError {
    fn from(e: E) -> Self {
        CliError(e.to_string())
    }
}

fn main() -> ExitCode {
    let cli = Cli::parse();
    let result = match cli.command {
        Command::Validate(args) => validate(&args),
        Command::LintRoas(args) => lint(&args),
        Command::Aspa(args) => aspa(&args),
    };
    match result {
        Ok(code) => code,
        Err(CliError(msg)) => {
            eprintln!("rov-check: error: {msg}");
            ExitCode::from(EXIT_ERROR)
        }
    }
}

fn load_vrps(source: &Source) -> Result<VrpSet, CliError> {
    let set = match (&source.vrps, &source.url) {
        (Some(path), _) => {
            let file = File::open(path)
                .map_err(|e| CliError(format!("cannot open {}: {e}", path.display())))?;
            VrpSet::from_json_reader(file)?
        }
        (None, Some(url)) => fetch(url)?,
        (None, None) => return Err(CliError("give --vrps FILE or --url URL".into())),
    };
    if let Some(first) = set.skipped.first() {
        eprintln!(
            "rov-check: warning: skipped {} malformed entries (first: {first})",
            set.skipped.len()
        );
    }
    Ok(set)
}

#[cfg(feature = "fetch")]
fn fetch(url: &str) -> Result<VrpSet, CliError> {
    let client = reqwest::blocking::Client::builder()
        .user_agent(concat!("rov-check/", env!("CARGO_PKG_VERSION")))
        .timeout(std::time::Duration::from_secs(300))
        .build()?;
    let response = client
        .get(url)
        .header(reqwest::header::ACCEPT, "application/json")
        .send()
        .map_err(|e| CliError(format!("cannot fetch {url}: {e}")))?;
    let status = response.status();
    if !status.is_success() {
        return Err(CliError(format!("cannot fetch {url}: HTTP {status}")));
    }
    let body = response
        .bytes()
        .map_err(|e| CliError(format!("cannot read {url}: {e}")))?;
    Ok(VrpSet::from_json_slice(&body)?)
}

#[cfg(not(feature = "fetch"))]
fn fetch(_url: &str) -> Result<VrpSet, CliError> {
    Err(CliError(
        "this build has no HTTP support (feature \"fetch\" is disabled); use --vrps".into(),
    ))
}

/// Reads input lines with [`RouteReader`] from a file or standard input.
fn read_entries(input: Option<&Path>, skip_invalid: bool) -> Result<Vec<Entry>, CliError> {
    let reader: Box<dyn BufRead> = match input {
        Some(p) if p.as_os_str() != "-" => {
            let file =
                File::open(p).map_err(|e| CliError(format!("cannot open {}: {e}", p.display())))?;
            Box::new(BufReader::new(file))
        }
        _ => {
            if input.is_none() && io::stdin().is_terminal() {
                return Err(CliError(
                    "no routes given: pass PREFIX ORIGIN, --input FILE, or pipe routes on stdin"
                        .into(),
                ));
            }
            Box::new(io::stdin().lock())
        }
    };
    let mut parser = RouteReader::new();
    let mut entries = Vec::new();
    for line in reader.lines() {
        let line = line?;
        match parser.parse_line(&line) {
            Ok(Some(entry)) => entries.push(entry),
            Ok(None) => {}
            Err(e) if skip_invalid => eprintln!("rov-check: warning: skipping {e}"),
            Err(e) => return Err(e.into()),
        }
    }
    Ok(entries)
}

fn validate(args: &ValidateArgs) -> Result<ExitCode, CliError> {
    let routes: Vec<Route> = match (args.prefix, args.origin) {
        (Some(prefix), Some(origin)) => vec![Route::new(prefix, origin)],
        _ => {
            let mut routes = Vec::new();
            for entry in read_entries(args.input.as_deref(), args.skip_invalid)? {
                match entry {
                    Entry::Route(r) => routes.push(r),
                    Entry::Prefix(p) if args.skip_invalid => {
                        eprintln!("rov-check: warning: skipping {p}: no origin AS");
                    }
                    Entry::Prefix(p) => {
                        return Err(CliError(format!("{p}: no origin AS given")));
                    }
                }
            }
            routes
        }
    };
    let set = load_vrps(&args.source)?;
    let validator = Validator::new(set.vrps);
    let results: Vec<Validation<'_>> = routes.iter().map(|r| validator.validate(r)).collect();

    let stdout = io::stdout();
    let mut out = io::BufWriter::new(stdout.lock());
    let written = match args.format {
        Format::Text => write_text(&mut out, &results, args.verbose),
        Format::Json => write_json(&mut out, &results),
        Format::Csv => write_csv(&mut out, &results),
    }
    .and_then(|()| out.flush());
    if let Err(e) = written {
        if e.kind() != io::ErrorKind::BrokenPipe {
            return Err(e.into());
        }
    }

    let count = |s: RovState| results.iter().filter(|r| r.state == s).count();
    let failed = match args.fail_on {
        FailOn::Invalid => count(RovState::Invalid) > 0,
        FailOn::NotFound => count(RovState::Invalid) + count(RovState::NotFound) > 0,
        FailOn::Never => false,
    };
    Ok(if failed {
        ExitCode::from(EXIT_FAIL)
    } else {
        ExitCode::SUCCESS
    })
}

fn origin_str(route: &Route) -> String {
    route.origin.map(|a| a.to_string()).unwrap_or_default()
}

fn join<T: std::fmt::Display>(items: &[T], sep: &str) -> String {
    items
        .iter()
        .map(ToString::to_string)
        .collect::<Vec<_>>()
        .join(sep)
}

/// One-line explanation of a result.
fn explain(v: &Validation<'_>) -> String {
    match v.state {
        RovState::Valid => format!("matched by {}", join(&v.matched, ", ")),
        RovState::NotFound => "no covering VRP".to_string(),
        RovState::Invalid => {
            let own = v
                .covering
                .iter()
                .filter(|vrp| Some(vrp.asn) == v.route.origin)
                .max_by_key(|vrp| vrp.max_length);
            match own {
                Some(vrp) => format!("too specific: {vrp} allows at most /{}", vrp.max_length),
                None if v.route.origin.is_none() => {
                    "origin unknown (AS_SET) but covered by a VRP".to_string()
                }
                None => {
                    let shown: Vec<_> = v.covering.iter().take(3).collect();
                    let more = v.covering.len().saturating_sub(shown.len());
                    let mut s = format!("origin not authorised; covered by {}", join(&shown, ", "));
                    if more > 0 {
                        s.push_str(&format!(" (+{more} more)"));
                    }
                    s
                }
            }
        }
    }
}

fn write_text(out: &mut impl Write, results: &[Validation<'_>], verbose: bool) -> io::Result<()> {
    for v in results {
        let origin = v
            .route
            .origin
            .map_or_else(|| "-".to_string(), |a| a.to_string());
        writeln!(
            out,
            "{:<9} {} {}: {}",
            v.state.as_str(),
            v.route.prefix,
            origin,
            explain(v)
        )?;
        if verbose {
            for vrp in &v.covering {
                writeln!(out, "          covering {vrp}")?;
            }
        }
    }
    if results.len() > 1 {
        let count = |s: RovState| results.iter().filter(|r| r.state == s).count();
        writeln!(
            out,
            "{} routes: {} valid, {} invalid, {} not-found",
            results.len(),
            count(RovState::Valid),
            count(RovState::Invalid),
            count(RovState::NotFound)
        )?;
    }
    Ok(())
}

fn write_json(out: &mut impl Write, results: &[Validation<'_>]) -> io::Result<()> {
    serde_json::to_writer_pretty(&mut *out, results)?;
    writeln!(out)
}

fn write_csv(out: &mut impl Write, results: &[Validation<'_>]) -> io::Result<()> {
    writeln!(out, "prefix,origin,state,reason,matched,covering")?;
    for v in results {
        writeln!(
            out,
            "{},{},{},{},{},{}",
            v.route.prefix,
            origin_str(&v.route),
            v.state.as_str(),
            v.reason.map(|r| r.as_str()).unwrap_or_default(),
            join(&v.matched, ";"),
            join(&v.covering, ";")
        )?;
    }
    Ok(())
}

#[derive(Args)]
struct LintArgs {
    #[command(flatten)]
    source: Source,
    /// The AS whose ROAs are checked, e.g. AS64496.
    #[arg(long)]
    asn: Asn,
    /// Prefixes the AS announces: bare prefixes or any `validate` input
    /// format ("-" for stdin). Routes with another origin are ignored.
    #[arg(short, long, value_name = "FILE")]
    announcements: Option<PathBuf>,
    /// Output format.
    #[arg(short, long, value_enum, default_value_t = Format::Text)]
    format: Format,
    /// Skip unparsable announcement lines (with a warning).
    #[arg(long)]
    skip_invalid: bool,
}

#[derive(Clone, Copy, PartialEq, Eq, ValueEnum)]
enum DirectionArg {
    /// Route received from a customer, lateral peer or route server.
    Upstream,
    /// Route received from a provider.
    Downstream,
}

#[derive(Args)]
struct AspaArgs {
    #[command(flatten)]
    source: Source,
    /// AS path as printed by routers: neighbor first, origin last,
    /// e.g. "64498 64496"; AS_SETs as {64510,64511}.
    #[arg(long)]
    path: String,
    /// Relationship to the neighbor the route was received from.
    #[arg(short, long, value_enum, default_value_t = DirectionArg::Upstream)]
    direction: DirectionArg,
    /// AS of the BGP neighbor; enables the check that the most recently
    /// added AS is the neighbor's (omit for transparent route servers).
    #[arg(long)]
    neighbor: Option<Asn>,
    /// Output format.
    #[arg(short, long, value_enum, default_value_t = Format::Text)]
    format: Format,
    /// Show every hop check and the ramp lengths.
    #[arg(short, long)]
    verbose: bool,
}

fn csv_quote(s: &str) -> String {
    if s.contains([',', '"', '\n']) {
        format!("\"{}\"", s.replace('"', "\"\""))
    } else {
        s.to_string()
    }
}

/// Runs `f` on a buffered stdout; a closed pipe is not an error.
fn with_stdout(f: impl FnOnce(&mut dyn Write) -> io::Result<()>) -> Result<(), CliError> {
    let stdout = io::stdout();
    let mut out = io::BufWriter::new(stdout.lock());
    match f(&mut out).and_then(|()| out.flush()) {
        Err(e) if e.kind() != io::ErrorKind::BrokenPipe => Err(e.into()),
        _ => Ok(()),
    }
}

fn lint(args: &LintArgs) -> Result<ExitCode, CliError> {
    let announcements = match &args.announcements {
        Some(path) => {
            let mut prefixes = Vec::new();
            for entry in read_entries(Some(path), args.skip_invalid)? {
                match entry {
                    Entry::Prefix(p) => prefixes.push(p),
                    Entry::Route(r) if r.origin == Some(args.asn) => prefixes.push(r.prefix),
                    Entry::Route(_) => {}
                }
            }
            Some(prefixes)
        }
        None => None,
    };
    let set = load_vrps(&args.source)?;
    let validator = Validator::new(set.vrps);
    let report = lint_roas(&validator, args.asn, announcements.as_deref());

    with_stdout(|out| {
        match args.format {
            Format::Json => {
                serde_json::to_writer_pretty(&mut *out, &report)?;
                writeln!(out)
            }
            Format::Csv => {
                writeln!(out, "severity,code,vrp,prefix,message")?;
                for f in &report.findings {
                    let vrp = f.vrp.as_ref().map(ToString::to_string).unwrap_or_default();
                    let prefix = f.prefix.map(|p| p.to_string()).unwrap_or_default();
                    writeln!(
                        out,
                        "{},{},{},{},{}",
                        f.severity,
                        f.code,
                        vrp,
                        prefix,
                        csv_quote(&f.message)
                    )?;
                }
                Ok(())
            }
            Format::Text => {
                for f in &report.findings {
                    let subject = f
                        .vrp
                        .as_ref()
                        .map(ToString::to_string)
                        .or_else(|| f.prefix.map(|p| p.to_string()));
                    match subject {
                        Some(s) => writeln!(out, "{}[{}] {s}: {}", f.severity, f.code, f.message)?,
                        None => writeln!(out, "{}[{}]: {}", f.severity, f.code, f.message)?,
                    }
                }
                let count = |s: Severity| report.findings.iter().filter(|f| f.severity == s).count();
                let announced = report
                    .announcements
                    .map(|n| format!(", {n} announcements"))
                    .unwrap_or_default();
                writeln!(
                    out,
                    "{}: {} VRPs{announced}; {} errors, {} warnings, {} info",
                    report.asn,
                    report.vrps,
                    count(Severity::Error),
                    count(Severity::Warning),
                    count(Severity::Info)
                )
            }
        }
    })?;
    Ok(if report.max_severity() >= Some(Severity::Warning) {
        ExitCode::from(EXIT_FAIL)
    } else {
        ExitCode::SUCCESS
    })
}

fn aspa(args: &AspaArgs) -> Result<ExitCode, CliError> {
    let path: AsPath = args.path.parse().map_err(CliError)?;
    let set = load_vrps(&args.source)?;
    if set.aspas.is_empty() {
        eprintln!("rov-check: warning: the VRP data contains no ASPA objects");
    }
    let verifier = AspaVerifier::new(&set.aspas);
    let direction = match args.direction {
        DirectionArg::Upstream => Direction::Upstream,
        DirectionArg::Downstream => Direction::Downstream,
    };
    let verdict = verifier.verify(&path, direction, args.neighbor);

    with_stdout(|out| {
        match args.format {
            Format::Json => {
                serde_json::to_writer_pretty(&mut *out, &verdict)?;
                writeln!(out)
            }
            Format::Csv => {
                writeln!(out, "state,path,reason")?;
                writeln!(out, "{},{},{}", verdict.state, path, csv_quote(&verdict.reason))
            }
            Format::Text => {
                writeln!(out, "{:<9} {path}: {}", verdict.state.as_str(), verdict.reason)?;
                if args.verbose {
                    for hop in &verdict.up_hops {
                        writeln!(
                            out,
                            "          authorized({}, {}) = {}",
                            hop.customer,
                            hop.provider,
                            hop.result.as_str()
                        )?;
                    }
                    if let Some([max_up, min_up, max_down, min_down]) = verdict.ramps {
                        writeln!(
                            out,
                            "          N={} max_up_ramp={max_up} min_up_ramp={min_up} \
                             max_down_ramp={max_down} min_down_ramp={min_down}",
                            verdict.path.len()
                        )?;
                    }
                }
                Ok(())
            }
        }
    })?;
    Ok(if verdict.state == AspaState::Invalid {
        ExitCode::from(EXIT_FAIL)
    } else {
        ExitCode::SUCCESS
    })
}
