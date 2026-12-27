//! End-to-end tests of the `rov-check` binary. They only use the synthetic
//! fixtures in `tests/fixtures` and never touch the network.

use assert_cmd::Command;
use predicates::prelude::*;

const BIN: &str = env!("CARGO_BIN_EXE_rov-check");

fn fixture(name: &str) -> String {
    format!("{}/tests/fixtures/{name}", env!("CARGO_MANIFEST_DIR"))
}

fn rov() -> Command {
    Command::new(BIN)
}

fn validate(vrps: &str) -> Command {
    let mut cmd = rov();
    cmd.args(["validate", "--vrps", &fixture(vrps)]);
    cmd
}

#[test]
fn single_valid_route_exits_zero() {
    validate("routinator.json")
        .args(["192.0.2.0/24", "AS64496"])
        .assert()
        .success()
        .stdout(predicate::str::starts_with("valid"))
        .stdout(predicate::str::contains(
            "matched by 192.0.2.0/24-24 AS64496",
        ));
}

#[test]
fn single_invalid_route_exits_one() {
    validate("routinator.json")
        .args(["192.0.2.0/25", "64496"])
        .assert()
        .code(1)
        .stdout(predicate::str::starts_with("invalid"))
        .stdout(predicate::str::contains("too specific"));
}

#[test]
fn not_found_respects_fail_on() {
    validate("routinator.json")
        .args(["203.0.113.0/24", "AS64496"])
        .assert()
        .success()
        .stdout(predicate::str::starts_with("not-found"));
    validate("routinator.json")
        .args(["203.0.113.0/24", "AS64496", "--fail-on", "not-found"])
        .assert()
        .code(1);
    validate("routinator.json")
        .args(["192.0.2.0/25", "AS64496", "--fail-on", "never"])
        .assert()
        .success();
}

#[test]
fn batch_from_file_text_summary() {
    validate("routinator.json")
        .args(["--input", &fixture("routes.txt")])
        .assert()
        .code(1)
        .stdout(predicate::str::contains(
            "11 routes: 5 valid, 5 invalid, 1 not-found",
        ));
}

#[test]
fn both_json_formats_give_identical_results() {
    let run = |vrps: &str| {
        let out = validate(vrps)
            .args(["--input", &fixture("routes.txt"), "--format", "csv"])
            .assert()
            .code(1)
            .get_output()
            .stdout
            .clone();
        String::from_utf8(out).unwrap()
    };
    let routinator = run("routinator.json");
    let rpki_client = run("rpki-client.json");
    // Only the trust anchor column could differ, and both fixtures use the
    // same names, so the outputs must be identical.
    assert_eq!(routinator, rpki_client);
    let lines: Vec<&str> = routinator.lines().collect();
    assert_eq!(lines[0], "prefix,origin,state,reason,matched,covering");
    assert_eq!(
        lines[2],
        "192.0.2.0/25,AS64496,invalid,length,,192.0.2.0/24-24 AS64496"
    );
    assert_eq!(lines.len(), 12);
}

#[test]
fn stdin_and_json_output() {
    let out = validate("rpki-client.json")
        .args(["--input", "-", "--format", "json"])
        .write_stdin("198.51.100.0/26 AS64496\n203.0.113.0/26 AS64496\n")
        .assert()
        .code(1)
        .get_output()
        .stdout
        .clone();
    let json: serde_json::Value = serde_json::from_slice(&out).unwrap();
    let arr = json.as_array().unwrap();
    assert_eq!(arr.len(), 2);
    assert_eq!(arr[0]["state"], "valid");
    assert_eq!(arr[0]["route"]["prefix"], "198.51.100.0/26");
    assert_eq!(arr[0]["route"]["origin"], "AS64496");
    assert_eq!(arr[0]["matched"][0]["max_length"], 26);
    assert_eq!(arr[1]["state"], "invalid");
    assert_eq!(arr[1]["reason"], "as");
    assert_eq!(arr[1]["covering"][0]["asn"], "AS0");
}

#[test]
fn implicit_stdin_when_piped() {
    validate("routinator.json")
        .write_stdin("2001:db8:1000::/36 AS64498\n")
        .assert()
        .success()
        .stdout(predicate::str::starts_with("valid"));
}

#[test]
fn bgpdump_input() {
    validate("routinator.json")
        .args(["--input", &fixture("bgpdump.txt"), "--format", "csv"])
        .assert()
        .code(1)
        .stdout(predicate::str::contains(
            "192.0.2.0/24,AS64496,valid,,192.0.2.0/24-24 AS64496,",
        ))
        .stdout(predicate::str::contains(
            "198.51.100.0/25,AS64497,invalid,length,",
        ))
        .stdout(predicate::str::contains(
            "203.0.113.128/25,AS64500,not-found,,,",
        ))
        // AS_SET origin: unknown origin, covered, therefore Invalid.
        .stdout(predicate::str::contains("2001:db8::/32,,invalid,as,,"));
}

#[test]
fn bird_input() {
    validate("routinator.json")
        .args(["--input", &fixture("bird.txt")])
        .assert()
        .code(1)
        .stdout(predicate::str::contains("valid     192.0.2.0/24 AS64496"))
        .stdout(predicate::str::contains("invalid   192.0.2.0/24 AS64511"))
        .stdout(predicate::str::contains("valid     2001:db8::/48 AS64496"))
        .stdout(predicate::str::contains("3 routes: 2 valid, 1 invalid"));
}

#[test]
fn verbose_lists_covering_vrps() {
    validate("routinator.json")
        .args(["2001:db8:1000::/36", "AS64498", "--verbose"])
        .assert()
        .success()
        .stdout(predicate::str::contains(
            "covering 2001:db8::/32-48 AS64496",
        ))
        .stdout(predicate::str::contains(
            "covering 2001:db8:1000::/36-36 AS64498",
        ));
}

#[test]
fn bad_input_line_is_an_error_unless_skipped() {
    validate("routinator.json")
        .write_stdin("192.0.2.0/24 AS64496\nnot a route\n")
        .assert()
        .code(2)
        .stderr(predicate::str::contains("line 2"));
    validate("routinator.json")
        .args(["--skip-invalid"])
        .write_stdin("192.0.2.0/24 AS64496\nnot a route\n192.0.2.0/24\n")
        .assert()
        .success()
        .stderr(predicate::str::contains("skipping line 2"))
        .stderr(predicate::str::contains("no origin AS"));
}

#[test]
fn usage_and_load_errors_exit_two() {
    // No VRP source.
    rov()
        .args(["validate", "192.0.2.0/24", "AS64496"])
        .assert()
        .code(2);
    // Both sources.
    rov()
        .args([
            "validate",
            "--vrps",
            "a.json",
            "--url",
            "https://rp.example.net/json",
        ])
        .args(["192.0.2.0/24", "AS64496"])
        .assert()
        .code(2);
    // Host bits set in the prefix argument.
    validate("routinator.json")
        .args(["192.0.2.1/24", "AS64496"])
        .assert()
        .code(2)
        .stderr(predicate::str::contains("bits after the prefix length"));
    // Missing file.
    validate("does-not-exist.json")
        .args(["192.0.2.0/24", "AS64496"])
        .assert()
        .code(2)
        .stderr(predicate::str::contains("cannot open"));
    // Not JSON.
    validate("routes.txt")
        .args(["192.0.2.0/24", "AS64496"])
        .assert()
        .code(2)
        .stderr(predicate::str::contains("cannot parse VRP JSON"));
}

#[test]
fn help_and_version() {
    rov().arg("--version").assert().success();
    rov()
        .args(["validate", "--help"])
        .assert()
        .success()
        .stdout(predicate::str::contains("--fail-on"));
}
