//! `zoli select`: Phase 3 milestone 3 dependency-selection accounting
//! over local wheel files. No download, installation or Python
//! execution; feed checking is a separate scope.
use crate::{Cli, Usage, config, mode, output, suspicious, worker};
use anyhow::Result;
use clap::Args;
use serde::Serialize;
use std::{path::PathBuf, time::Instant};
use zoli_intel::{
    feed::{read_bounded, sha256},
    model::{GoTime, Identity},
    pep440::Version,
};
use zoli_pms::{
    requirements::Requirements,
    selection::{
        RootRequest, SelectedDistribution, SelectionGap, SelectionOptions, SelectionReport,
        TargetEnvironment, evaluate, normalize_name, parse_requirement,
    },
};
use zoli_policy::{
    Action, Mode,
    assessment::{Decision, Evidence, Suspicious, decide},
};

#[derive(Args)]
pub struct SelectArgs {
    /// Full target interpreter version, e.g. 3.12.4.
    #[arg(long)]
    python_full_version: String,
    /// Target sys_platform marker value, e.g. linux, darwin, win32.
    #[arg(long)]
    sys_platform: String,
    /// Target platform_machine marker value, e.g. x86_64, arm64.
    #[arg(long)]
    platform_machine: String,
    /// Accepted platform tag; repeat for each (e.g. manylinux_2_17_x86_64).
    #[arg(long = "platform-tag", required = true)]
    platform_tags: Vec<String>,
    /// Accepted ABI tag; repeat. Defaults to the CPython exact ABI.
    #[arg(long = "abi-tag")]
    abi_tags: Vec<String>,
    /// implementation_name marker value.
    #[arg(long, default_value = "cpython")]
    implementation_name: String,
    /// Wheel implementation tag prefix (cp, pp, …); derived when known.
    #[arg(long)]
    implementation_tag: Option<String>,
    /// implementation_version marker value; defaults to the Python version.
    #[arg(long)]
    implementation_version: Option<String>,
    /// os_name marker value; derived from sys_platform when omitted.
    #[arg(long)]
    os_name: Option<String>,
    /// platform_system marker value; derived from sys_platform when omitted.
    #[arg(long)]
    platform_system: Option<String>,
    /// platform_release marker value.
    #[arg(long, default_value = "")]
    platform_release: String,
    /// platform_version marker value.
    #[arg(long, default_value = "")]
    platform_version: String,
    /// platform_python_implementation marker value.
    #[arg(long)]
    platform_python_implementation: Option<String>,
    /// Root request `name` or `name[extra,…]`; repeat. Defaults to
    /// every supplied wheel with no extras.
    #[arg(long = "root")]
    roots: Vec<String>,
    /// Strict hash-pinned requirements file the wheels must match exactly.
    #[arg(long)]
    requirements: Option<PathBuf>,
    /// Registry identity for requirements pins and wheel identities.
    #[arg(long, default_value = "https://pypi.org")]
    registry: String,
    /// Accept prerelease distributions no specifier asked for (pip --pre).
    #[arg(long)]
    allow_prereleases: bool,
    /// Local wheel files forming the exact pinned set.
    #[arg(required = true)]
    wheels: Vec<PathBuf>,
}

#[derive(Serialize)]
struct SelectionAssessment {
    schema: u32,
    scope: &'static str,
    time: GoTime,
    mode: Mode,
    suspicious_policy: Suspicious,
    selection: SelectionReport,
    local_analysis: Vec<zoli_inspect::Report>,
    decision: Decision,
    elapsed_ms: u128,
    limitations: Vec<&'static str>,
}

fn usage(message: impl Into<String>) -> anyhow::Error {
    Usage(message.into()).into()
}

fn target(args: &SelectArgs) -> Result<TargetEnvironment> {
    let full = Version::parse(&args.python_full_version)
        .map_err(|_| usage("--python-full-version must be a PEP 440 version"))?;
    if full.release().len() < 2 {
        return Err(usage("--python-full-version must include major.minor"));
    }
    let (major, minor) = (full.release()[0], full.release()[1]);
    let implementation_tag = match &args.implementation_tag {
        Some(tag) => tag.clone(),
        None => match args.implementation_name.as_str() {
            "cpython" => "cp".into(),
            "pypy" => "pp".into(),
            "ironpython" => "ip".into(),
            "jython" => "jy".into(),
            _ => {
                return Err(usage(
                    "--implementation-tag is required for this implementation",
                ));
            }
        },
    };
    let abi_tags = if args.abi_tags.is_empty() {
        if implementation_tag == "cp" {
            vec![format!("cp{major}{minor}")]
        } else {
            vec![]
        }
    } else {
        args.abi_tags.clone()
    };
    Ok(TargetEnvironment {
        python_version: format!("{major}.{minor}"),
        python_full_version: args.python_full_version.clone(),
        implementation_version: args
            .implementation_version
            .clone()
            .unwrap_or_else(|| args.python_full_version.clone()),
        implementation_name: args.implementation_name.clone(),
        implementation_tag,
        os_name: args.os_name.clone().unwrap_or_else(|| {
            if args.sys_platform == "win32" {
                "nt".into()
            } else {
                "posix".into()
            }
        }),
        sys_platform: args.sys_platform.clone(),
        platform_machine: args.platform_machine.clone(),
        platform_system: args.platform_system.clone().unwrap_or_else(|| {
            match args.sys_platform.as_str() {
                "linux" => "Linux".into(),
                "darwin" => "Darwin".into(),
                "win32" => "Windows".into(),
                other => other.to_owned(),
            }
        }),
        platform_release: args.platform_release.clone(),
        platform_version: args.platform_version.clone(),
        platform_python_implementation: args.platform_python_implementation.clone().unwrap_or_else(
            || match args.implementation_name.as_str() {
                "cpython" => "CPython".into(),
                "pypy" => "PyPy".into(),
                other => other.to_owned(),
            },
        ),
        abi_tags,
        platform_tags: args.platform_tags.clone(),
    })
}

fn roots(args: &SelectArgs, distributions: &[SelectedDistribution]) -> Result<Vec<RootRequest>> {
    if args.roots.is_empty() {
        return Ok(distributions
            .iter()
            .map(|d| RootRequest {
                name: d.name.clone(),
                extras: vec![],
            })
            .collect());
    }
    args.roots
        .iter()
        .map(|text| {
            let requirement = parse_requirement(text)
                .map_err(|_| usage(format!("invalid --root {text:?}; use name[extra,…]")))?;
            if !requirement.specifier_text.is_empty() || requirement.marker.is_some() {
                return Err(usage(format!(
                    "invalid --root {text:?}; specifiers and markers are not root requests"
                )));
            }
            Ok(RootRequest {
                name: requirement.name,
                extras: requirement.extras,
            })
        })
        .collect()
}

fn selection_gap(kind: &str, package: &str, detail: String) -> SelectionGap {
    SelectionGap {
        kind: kind.into(),
        package: package.into(),
        detail,
    }
}

/// Cross-check the wheel set against strict hash pins, when supplied.
fn check_requirements(
    args: &SelectArgs,
    distributions: &[SelectedDistribution],
    selection: &mut SelectionReport,
) -> Result<()> {
    let Some(path) = &args.requirements else {
        return Ok(());
    };
    let requirements = Requirements::read(path, &args.registry)?;
    for gap in &requirements.gaps {
        selection.gaps.push(selection_gap(
            "requirements_input_gap",
            "",
            format!("line {}: {}", gap.line, gap.reason),
        ));
    }
    for pin in &requirements.packages {
        let name = &pin.identity.name;
        let Some(distribution) = distributions
            .iter()
            .find(|d| normalize_name(&d.name) == *name)
        else {
            selection.gaps.push(selection_gap(
                "missing_pinned_wheel",
                name,
                format!(
                    "requirements pin {name}=={} has no supplied wheel",
                    pin.identity.version
                ),
            ));
            continue;
        };
        if !zoli_intel::pep440::equivalent(&distribution.version, &pin.identity.version)
            .unwrap_or(false)
        {
            selection.gaps.push(selection_gap(
                "pinned_version_mismatch",
                name,
                format!(
                    "wheel version {} is not the pinned {}",
                    distribution.version, pin.identity.version
                ),
            ));
        }
        match &distribution.sha256 {
            Some(digest) if pin.sha256.iter().any(|allowed| allowed == digest) => {}
            _ => selection.gaps.push(selection_gap(
                "pinned_hash_mismatch",
                name,
                "wheel SHA-256 is not one of the pinned hashes".into(),
            )),
        }
    }
    for distribution in distributions {
        let name = normalize_name(&distribution.name);
        if !requirements
            .packages
            .iter()
            .any(|pin| pin.identity.name == name)
        {
            selection.gaps.push(selection_gap(
                "unpinned_wheel",
                &name,
                "supplied wheel has no requirements pin".into(),
            ));
        }
    }
    Ok(())
}

pub fn run(cli: &Cli, args: &SelectArgs) -> Result<u8> {
    let started = Instant::now();
    let home = config::Config::home()?;
    let config = if home.join("config.json").exists() {
        config::Config::load()?.1
    } else {
        config::Config::offline()
    };
    let target = target(args)?;
    let mut distributions = Vec::new();
    let mut local_analysis = Vec::new();
    for archive in &args.wheels {
        let filename = archive
            .file_name()
            .and_then(|name| name.to_str())
            .map(str::to_owned)
            .ok_or_else(|| usage("wheel filename must be UTF-8"))?;
        if !filename.ends_with(".whl") {
            return Err(usage(
                "select requires wheel files (.whl); source distributions refuse",
            ));
        }
        let stem = filename.trim_end_matches(".whl");
        let parts: Vec<&str> = stem.split('-').collect();
        if parts.len() != 5 && parts.len() != 6 {
            return Err(usage(format!("invalid wheel filename {filename:?}")));
        }
        let mut identity = Identity {
            ecosystem: "PyPI".into(),
            name: parts[0].into(),
            version: parts[1].into(),
            registry: args.registry.clone(),
            ..Default::default()
        };
        identity
            .normalize()
            .map_err(|e| usage(format!("invalid wheel identity: {e}")))?;
        let report =
            if std::fs::metadata(archive)?.len() > config.analysis.max_artifact_bytes as u64 {
                zoli_inspect::Report::unavailable(
                    identity.clone(),
                    &config.analysis,
                    "artifact_byte_limit_exceeded_before_acquisition",
                )
            } else {
                let bytes = read_bounded(archive, config.analysis.max_artifact_bytes)?;
                identity.sha256 = sha256(&bytes);
                worker::inspect_named(&bytes, identity.clone(), Some(&filename), &config.analysis)
            };
        let distribution = match &report.wheel {
            Some(wheel) => SelectedDistribution {
                name: wheel.metadata_name.clone(),
                version: wheel.metadata_version_value.clone(),
                filename: Some(filename.clone()),
                sha256: Some(report.artifact_sha256.clone()),
                metadata_version: Some(wheel.metadata_version.clone()),
                requires_python: wheel.requires_python.clone(),
                requires_dist: Some(wheel.requires_dist.clone()),
                provides_extra: Some(wheel.provides_extra.clone()),
                python_tags: wheel.python_tags.clone(),
                abi_tags: wheel.abi_tags.clone(),
                platform_tags: wheel.platform_tags.clone(),
            },
            None => SelectedDistribution {
                name: identity.name.clone(),
                version: identity.version.clone(),
                filename: Some(filename.clone()),
                sha256: (!report.artifact_sha256.is_empty())
                    .then(|| report.artifact_sha256.clone()),
                metadata_version: None,
                requires_python: None,
                requires_dist: None,
                provides_extra: None,
                python_tags: vec![],
                abi_tags: vec![],
                platform_tags: vec![],
            },
        };
        distributions.push(distribution);
        local_analysis.push(report);
    }

    let roots = roots(args, &distributions)?;
    let mut selection = evaluate(
        &target,
        &roots,
        &distributions,
        SelectionOptions {
            allow_prereleases: args.allow_prereleases,
        },
    );
    check_requirements(args, &distributions, &mut selection)?;
    selection.gaps.sort();
    selection.gaps.dedup();
    selection.complete = selection.gaps.is_empty();

    let now = GoTime::now();
    let suspicious_policy = suspicious(cli, config.policy.suspicious);
    let wheel_decisions: Vec<Decision> = local_analysis
        .iter()
        .map(|report| {
            decide(
                Evidence {
                    local: Some(report),
                    require_local: true,
                    ..Default::default()
                },
                mode(cli),
                suspicious_policy,
                &now,
            )
        })
        .collect();
    let mut reasons: Vec<String> = selection
        .gaps
        .iter()
        .map(|gap| format!("selection_gap:{}:{}", gap.kind, gap.package))
        .collect();
    for (report, decision) in local_analysis.iter().zip(&wheel_decisions) {
        reasons.extend(
            decision
                .reasons
                .iter()
                .map(|reason| format!("{}:{reason}", report.identity.name)),
        );
    }
    reasons.sort();
    reasons.dedup();
    let blocked = wheel_decisions.iter().any(|d| d.exit_code == 10);
    let incomplete = !selection.complete
        || wheel_decisions.iter().any(|d| !d.complete)
        || local_analysis.iter().any(|r| !r.complete);
    let warning = wheel_decisions
        .iter()
        .any(|d| matches!(d.action, Action::Warn));
    let decision = if blocked {
        Decision {
            action: Action::Block,
            complete: !incomplete,
            exit_code: 10,
            reasons,
        }
    } else if incomplete {
        Decision {
            action: Action::Block,
            complete: false,
            exit_code: 12,
            reasons,
        }
    } else if warning {
        Decision {
            action: Action::Warn,
            complete: true,
            exit_code: 0,
            reasons,
        }
    } else {
        Decision {
            action: Action::Allow,
            complete: true,
            exit_code: 0,
            reasons,
        }
    };
    let code = decision.exit_code;
    let report = SelectionAssessment {
        schema: 1,
        scope: "python_selection_only",
        time: now,
        mode: mode(cli),
        suspicious_policy,
        selection,
        local_analysis,
        decision,
        elapsed_ms: started.elapsed().as_millis(),
        limitations: vec![
            "Feed checking was not performed; this selection result cannot grant installation approval",
            "Selection accounting only: nothing was downloaded, installed or executed",
        ],
    };
    output::emit(&report, cli.json, &home)?;
    Ok(code)
}
