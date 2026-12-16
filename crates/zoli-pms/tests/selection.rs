//! Phase 3 milestone 3: complete dependency selection accounting.
#![allow(clippy::unwrap_used)]
use zoli_pms::selection::*;

fn target() -> TargetEnvironment {
    TargetEnvironment {
        python_version: "3.12".into(),
        python_full_version: "3.12.4".into(),
        implementation_name: "cpython".into(),
        implementation_version: "3.12.4".into(),
        implementation_tag: "cp".into(),
        os_name: "posix".into(),
        sys_platform: "linux".into(),
        platform_machine: "x86_64".into(),
        platform_system: "Linux".into(),
        platform_release: "6.8.0".into(),
        platform_version: "#1".into(),
        platform_python_implementation: "CPython".into(),
        abi_tags: vec!["cp312".into()],
        platform_tags: vec!["manylinux_2_17_x86_64".into(), "linux_x86_64".into()],
    }
}

fn dist(name: &str, version: &str) -> SelectedDistribution {
    SelectedDistribution {
        name: name.into(),
        version: version.into(),
        filename: Some(format!(
            "{}-{version}-py3-none-any.whl",
            name.replace('-', "_")
        )),
        sha256: Some("a".repeat(64)),
        metadata_version: Some("2.1".into()),
        requires_python: None,
        requires_dist: Some(vec![]),
        provides_extra: Some(vec![]),
        python_tags: vec!["py3".into()],
        abi_tags: vec!["none".into()],
        platform_tags: vec!["any".into()],
    }
}
fn root(name: &str) -> RootRequest {
    RootRequest {
        name: name.into(),
        extras: vec![],
    }
}
fn root_extra(name: &str, extra: &str) -> RootRequest {
    RootRequest {
        name: name.into(),
        extras: vec![extra.into()],
    }
}
fn kinds(report: &SelectionReport) -> Vec<&str> {
    report.gaps.iter().map(|g| g.kind.as_str()).collect()
}
fn evaluate(roots: &[RootRequest], distributions: &[SelectedDistribution]) -> SelectionReport {
    zoli_pms::selection::evaluate(&target(), roots, distributions, SelectionOptions::default())
}

#[test]
fn complete_selection_with_transitive_and_marker_skips() {
    let mut app = dist("app", "1.0");
    app.requires_dist = Some(vec![
        "Lib_A>=2,<3".into(),
        "win-only; sys_platform == 'win32'".into(),
        "old; python_version < '3.10'".into(),
    ]);
    let mut lib = dist("lib-a", "2.5");
    lib.requires_dist = Some(vec!["base~=1.4".into()]);
    let base = dist("base", "1.9");
    let report = evaluate(&[root("app")], &[app, lib, base]);
    assert!(report.complete, "{:?}", report.gaps);
    assert_eq!(report.edges.len(), 2);
    assert_eq!(report.skipped.len(), 2);
    assert!(report.edges.iter().all(|e| e.satisfied));
}

#[test]
fn missing_extra_conflicting_and_duplicate_refuse() {
    let mut app = dist("app", "1.0");
    app.requires_dist = Some(vec!["missing>=1".into(), "lib>=2".into()]);
    let lib = dist("lib", "1.0");
    let stray = dist("stray", "1.0");
    let report = evaluate(&[root("app")], &[app, lib, stray]);
    assert!(!report.complete);
    assert!(kinds(&report).contains(&"missing_dependency"));
    assert!(kinds(&report).contains(&"version_conflict"));
    assert!(kinds(&report).contains(&"extra_distribution"));

    let report = evaluate(&[root("app")], &[dist("app", "1.0"), dist("App", "1.0")]);
    assert!(kinds(&report).contains(&"duplicate_distribution"));
    let report = evaluate(&[root("nope")], &[dist("app", "1.0")]);
    assert!(kinds(&report).contains(&"missing_root"));
    assert!(kinds(&report).contains(&"extra_distribution"));
}

#[test]
fn extras_propagate_transitively_and_unknown_extras_refuse() {
    let mut app = dist("app", "1.0");
    app.provides_extra = Some(vec!["test".into()]);
    app.requires_dist = Some(vec![
        "lib[fast]>=1; extra == 'test'".into(),
        "core>=1".into(),
    ]);
    let mut lib = dist("lib", "1.0");
    lib.provides_extra = Some(vec!["fast".into()]);
    lib.requires_dist = Some(vec!["accel>=1; extra == 'fast'".into()]);
    let core = dist("core", "1.0");
    let accel = dist("accel", "1.0");

    // Without the extra, lib/accel are extra distributions.
    let report = evaluate(
        &[root("app")],
        &[app.clone(), lib.clone(), core.clone(), accel.clone()],
    );
    assert!(!report.complete);
    assert_eq!(
        kinds(&report)
            .iter()
            .filter(|k| **k == "extra_distribution")
            .count(),
        2
    );

    // With it, the whole chain is selected and extras recorded.
    let report = evaluate(
        &[root_extra("app", "Test")],
        &[app.clone(), lib.clone(), core.clone(), accel.clone()],
    );
    assert!(report.complete, "{:?}", report.gaps);
    let lib_resolved = report.selected.iter().find(|d| d.name == "lib").unwrap();
    assert_eq!(lib_resolved.extras, ["fast"]);

    // Unknown requested extra refuses.
    let report = evaluate(&[root_extra("app", "nope")], &[app, core]);
    assert!(kinds(&report).contains(&"unknown_extra"));
}

#[test]
fn undeclared_extra_marker_and_url_requirement_are_gaps() {
    let mut app = dist("app", "1.0");
    app.requires_dist = Some(vec![
        "lib; extra == 'ghost'".into(),
        "evil @ https://user:secret@example.org/evil.whl".into(),
        "broken>=".into(),
    ]);
    let report = evaluate(&[root("app")], &[app, dist("lib", "1.0")]);
    let kinds = kinds(&report);
    assert!(kinds.contains(&"undeclared_extra_in_marker"), "{kinds:?}");
    assert!(kinds.contains(&"unsupported_url_requirement"), "{kinds:?}");
    assert!(kinds.contains(&"invalid_version_specifier"), "{kinds:?}");
    assert!(
        !serde_json::to_string(&report).unwrap().contains("secret"),
        "gap details must not echo URLs or credentials"
    );
}

#[test]
fn marker_truth_table() {
    let target = target();
    let cases = [
        ("python_version >= '3.12'", true),
        ("python_version > '3.12'", false),
        ("python_version == '3.12.*'", true),
        ("python_version == '3.1.*'", false),
        ("python_full_version >= '3.12.4'", true),
        ("python_full_version < '3.12.4'", false),
        ("python_version ~= '3.12'", true),
        ("sys_platform == 'linux' and os_name == 'posix'", true),
        (
            "sys_platform == 'win32' or platform_machine == 'x86_64'",
            true,
        ),
        ("not (sys_platform == 'win32')", true),
        ("'linux' == sys_platform", true),
        ("implementation_name == 'cpython'", true),
        ("platform_python_implementation == 'CPython'", true),
        ("'x86' in platform_machine", true),
        ("'arm' not in platform_machine", true),
        ("extra == 'test'", false),
        (
            "python_version >= '3.9' and (sys_platform == 'linux' or sys_platform == 'darwin')",
            true,
        ),
    ];
    for (text, expected) in cases {
        let marker = Marker::parse(text).unwrap();
        assert_eq!(marker.evaluate(&target, ""), expected, "{text}");
    }
    let marker = Marker::parse("extra == 'Test_Extra'").unwrap();
    assert!(marker.evaluate(&target, "test-extra"));
    for bad in [
        "unknown_var == 'x'",
        "python_version === '3.12'",
        "sys_platform ~= 'linux'",
        "python_version >= 'banana'",
        "(sys_platform == 'linux'",
        "sys_platform ==",
        "sys_platform == linux",
    ] {
        assert!(Marker::parse(bad).is_err(), "{bad}");
    }
}

#[test]
fn requirement_parsing_forms() {
    let req = parse_requirement("Some_Package[Extra_One, two] >=1.0, <2 ; python_version >= '3.9'")
        .unwrap();
    assert_eq!(req.name, "some-package");
    assert_eq!(req.extras, ["extra-one", "two"]);
    assert!(req.marker.is_some());
    let req = parse_requirement("legacy (>=1.0)").unwrap();
    assert_eq!(req.specifier_text, ">=1.0");
    for bad in [
        "x @ file:///tmp/x.whl",
        "x===1.0",
        "[extra]>=1",
        "x[]>=1",
        "x>=1; ",
        "",
    ] {
        assert!(parse_requirement(bad).is_err(), "{bad:?}");
    }
}

#[test]
fn tag_compatibility_matrix() {
    let target = target();
    let cases = [
        (("py3", "none", "any"), true),
        (("py312", "none", "any"), true),
        (("py39", "none", "any"), true),
        (("py313", "none", "any"), false),
        (("cp312", "cp312", "manylinux_2_17_x86_64"), true),
        (("cp312", "cp312", "manylinux_2_12_x86_64"), true),
        (("cp312", "cp312", "manylinux2014_x86_64"), true),
        (("cp312", "cp312", "manylinux_2_28_x86_64"), false),
        (("cp312", "cp312", "manylinux_2_17_aarch64"), false),
        (("cp37", "abi3", "manylinux_2_17_x86_64"), true),
        (("cp312", "abi3", "linux_x86_64"), true),
        (("cp313", "abi3", "linux_x86_64"), false),
        (("cp311", "cp311", "linux_x86_64"), false),
        (("pp310", "pp73", "linux_x86_64"), false),
        (("cp312", "none", "win_amd64"), false),
        (("cp312", "cp312", "musllinux_1_1_x86_64"), false),
    ];
    for ((python, abi, platform), expected) in cases {
        assert_eq!(
            tag_compatible(&target, python, abi, platform),
            expected,
            "{python}-{abi}-{platform}"
        );
    }
    // macOS family rules.
    let mut mac = target.clone();
    mac.sys_platform = "darwin".into();
    mac.platform_system = "Darwin".into();
    mac.platform_machine = "arm64".into();
    mac.platform_tags = vec!["macosx_14_0_arm64".into()];
    assert!(tag_compatible(&mac, "cp312", "cp312", "macosx_11_0_arm64"));
    assert!(tag_compatible(
        &mac,
        "cp312",
        "cp312",
        "macosx_10_9_universal2"
    ));
    assert!(!tag_compatible(&mac, "cp312", "cp312", "macosx_15_0_arm64"));
    assert!(!tag_compatible(
        &mac,
        "cp312",
        "cp312",
        "macosx_11_0_x86_64"
    ));
}

#[test]
fn incompatible_tags_and_requires_python_refuse() {
    let mut native = dist("native", "1.0");
    native.python_tags = vec!["cp311".into()];
    native.abi_tags = vec!["cp311".into()];
    native.platform_tags = vec!["manylinux_2_17_x86_64".into()];
    let report = evaluate(&[root("native")], &[native]);
    assert!(kinds(&report).contains(&"incompatible_wheel_tags"));

    let mut future = dist("future", "1.0");
    future.requires_python = Some(">=3.13".into());
    let report = evaluate(&[root("future")], &[future]);
    assert!(kinds(&report).contains(&"requires_python_unsatisfied"));

    let mut ok = dist("ok", "1.0");
    ok.requires_python = Some(">=3.9,!=3.12.3".into());
    assert!(evaluate(&[root("ok")], &[ok]).complete);
}

#[test]
fn prerelease_selection_policy() {
    let mut app = dist("app", "1.0");
    app.requires_dist = Some(vec!["lib>=1".into()]);
    let lib = dist("lib", "2.0a1");
    let report = evaluate(&[root("app")], &[app.clone(), lib.clone()]);
    assert!(kinds(&report).contains(&"prerelease_not_allowed"));

    // A specifier naming a prerelease opts in.
    app.requires_dist = Some(vec!["lib>=2.0a1".into()]);
    assert!(evaluate(&[root("app")], &[app.clone(), lib.clone()]).complete);

    // Explicit operator opt-in.
    app.requires_dist = Some(vec!["lib>=1".into()]);
    let report = zoli_pms::selection::evaluate(
        &target(),
        &[root("app")],
        &[app, lib],
        SelectionOptions {
            allow_prereleases: true,
        },
    );
    assert!(report.complete, "{:?}", report.gaps);
}

#[test]
fn cycles_and_self_dependencies_terminate() {
    let mut a = dist("a", "1.0");
    a.provides_extra = Some(vec!["loop".into()]);
    a.requires_dist = Some(vec!["b>=1".into(), "a[loop]>=1; extra == 'loop'".into()]);
    let mut b = dist("b", "1.0");
    b.requires_dist = Some(vec!["a>=1".into()]);
    let report = evaluate(&[root_extra("a", "loop")], &[a, b]);
    assert!(report.complete, "{:?}", report.gaps);
}

#[test]
fn missing_metadata_and_invalid_target_refuse() {
    let mut pin_only = dist("pin", "1.0");
    pin_only.requires_dist = None;
    pin_only.provides_extra = None;
    pin_only.metadata_version = None;
    pin_only.python_tags = vec![];
    let report = evaluate(&[root("pin")], &[pin_only]);
    assert!(kinds(&report).contains(&"missing_wheel_metadata"));

    let mut bad_target = target();
    bad_target.python_version = "3".into();
    let report = zoli_pms::selection::evaluate(
        &bad_target,
        &[root("pin")],
        &[dist("pin", "1.0")],
        SelectionOptions::default(),
    );
    assert!(kinds(&report).contains(&"invalid_target_environment"));

    let report = evaluate(&[], &[dist("pin", "1.0")]);
    assert!(kinds(&report).contains(&"no_roots"));
}

#[test]
fn version_equivalence_in_selection() {
    let mut app = dist("app", "1.0");
    app.requires_dist = Some(vec!["lib==1.0".into()]);
    // 1.0.0 is the same PEP 440 version as the ==1.0 pin.
    assert!(evaluate(&[root("app")], &[app, dist("lib", "1.0.0")]).complete);
}

#[test]
fn resource_bounds_refuse() {
    let many: Vec<_> = (0..=MAX_DISTRIBUTIONS)
        .map(|i| dist(&format!("pkg{i}"), "1.0"))
        .collect();
    let report = evaluate(&[root("pkg0")], &many);
    assert!(kinds(&report).contains(&"selection_resource_limit"));
    assert!(parse_requirement(&"x".repeat(MAX_REQUIREMENT_BYTES + 1)).is_err());
    assert!(Marker::parse(&"(".repeat(100)).is_err());
}
