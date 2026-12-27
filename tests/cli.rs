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

#[test]
fn lint_without_announcements() {
    rov()
        .args([
            "lint-roas",
            "--vrps",
            &fixture("routinator.json"),
            "--asn",
            "AS64496",
        ])
        .assert()
        .code(1)
        .stdout(predicate::str::contains(
            "warning[maxlength] 198.51.100.0/24-26 AS64496: ",
        ))
        .stdout(predicate::str::contains(
            "authorises 7 prefixes (/24 to /26)",
        ))
        .stdout(predicate::str::contains("authorises about 2^17 prefixes").not())
        .stdout(predicate::str::contains(
            "authorises 131071 prefixes (/32 to /48)",
        ))
        .stdout(predicate::str::contains(
            "info[redundant] 2001:db8:ffff::/48-48 AS64496",
        ))
        .stdout(predicate::str::contains(
            "AS64496: 4 VRPs; 0 errors, 2 warnings, 1 info",
        ));
}

#[test]
fn lint_with_announcements_csv() {
    let out = rov()
        .args([
            "lint-roas",
            "--vrps",
            &fixture("rpki-client.json"),
            "--asn",
            "64496",
        ])
        .args([
            "--announcements",
            &fixture("announcements.txt"),
            "--format",
            "csv",
        ])
        .assert()
        .code(1)
        .get_output()
        .stdout
        .clone();
    let text = String::from_utf8(out).unwrap();
    let codes: Vec<&str> = text
        .lines()
        .skip(1)
        .map(|l| l.split(',').nth(1).unwrap())
        .collect();
    assert_eq!(
        codes,
        vec![
            "announcement-invalid",
            "announcement-not-found",
            "maxlength",
            "maxlength",
            "unannounced",
            "as0",
            "redundant",
        ]
    );
    assert!(text.starts_with("severity,code,vrp,prefix,message\n"));
    assert!(text.contains("error,announcement-invalid,,203.0.113.0/26,"));
}

#[test]
fn lint_json_and_clean_as() {
    let out = rov()
        .args([
            "lint-roas",
            "--vrps",
            &fixture("routinator.json"),
            "--asn",
            "AS64497",
        ])
        .args(["--format", "json", "--announcements", "-"])
        .write_stdin("198.51.100.0/24\n")
        .assert()
        .success()
        .get_output()
        .stdout
        .clone();
    let json: serde_json::Value = serde_json::from_slice(&out).unwrap();
    assert_eq!(json["asn"], "AS64497");
    assert_eq!(json["vrps"], 1);
    assert_eq!(json["announcements"], 1);
    assert_eq!(json["findings"].as_array().unwrap().len(), 0);
}

#[test]
fn aspa_upstream_and_downstream() {
    let aspa = |path: &str, direction: &str| {
        let mut cmd = rov();
        cmd.args(["aspa", "--vrps", &fixture("routinator.json")])
            .args(["--path", path, "--direction", direction]);
        cmd
    };
    aspa("64498 64496", "upstream")
        .assert()
        .success()
        .stdout(predicate::str::starts_with("valid     64498 64496"));
    aspa("64496 64499", "upstream")
        .assert()
        .code(1)
        .stdout(predicate::str::starts_with("invalid"));
    aspa("64500 64497 64496", "upstream")
        .assert()
        .success()
        .stdout(predicate::str::starts_with("unknown"));
    aspa("64499 64496 64498", "downstream")
        .assert()
        .code(1)
        .stdout(predicate::str::contains("valley-free"));
    aspa("64499 64498 64496", "downstream")
        .args(["--verbose"])
        .assert()
        .success()
        .stdout(predicate::str::contains(
            "authorized(AS64496, AS64498) = provider+",
        ))
        .stdout(predicate::str::contains("N=3 max_up_ramp=3 min_up_ramp=3"));
}

#[test]
fn aspa_neighbor_check_and_formats() {
    rov()
        .args([
            "aspa",
            "--vrps",
            &fixture("rpki-client.json"),
            "--path",
            "64498 64496",
        ])
        .args(["--neighbor", "AS64511"])
        .assert()
        .code(1)
        .stdout(predicate::str::contains("neighbor"));
    let out = rov()
        .args([
            "aspa",
            "--vrps",
            &fixture("rpki-client.json"),
            "--path",
            "64498 {64496,64497}",
        ])
        .args(["--format", "json"])
        .assert()
        .code(1)
        .get_output()
        .stdout
        .clone();
    let json: serde_json::Value = serde_json::from_slice(&out).unwrap();
    assert_eq!(json["state"], "invalid");
    assert!(json["reason"].as_str().unwrap().contains("AS_SET"));
    rov()
        .args([
            "aspa",
            "--vrps",
            &fixture("routinator.json"),
            "--path",
            "64498 nope",
        ])
        .assert()
        .code(2);
}

#[test]
fn aspa_without_aspa_objects_warns() {
    let dir = std::env::temp_dir().join(format!("rov-check-test-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let file = dir.join("roas-only.json");
    std::fs::write(&file, r#"{"roas": []}"#).unwrap();
    rov()
        .args([
            "aspa",
            "--vrps",
            file.to_str().unwrap(),
            "--path",
            "64498 64496",
        ])
        .assert()
        .success()
        .stdout(predicate::str::starts_with("unknown"))
        .stderr(predicate::str::contains("no ASPA objects"));
    std::fs::remove_dir_all(&dir).ok();
}
