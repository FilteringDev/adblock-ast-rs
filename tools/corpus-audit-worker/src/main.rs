use std::collections::BTreeMap;
use std::fs::File;
use std::io::Read;
use std::panic::{AssertUnwindSafe, catch_unwind};

use adblock_ast::{
    FilterListGenerator, FilterListParseOptions, FilterListPipeline, FilterListValidator,
    ParseErrorKind, ParserOptions, Rule, ValidationOptions, compatibility_tables::SpecificPlatform,
};

const MAX_FILE_BYTES: usize = 4 * 1024 * 1024;
const MAX_FILE_LINES: usize = 1_000_000;

#[derive(Default)]
struct Counts {
    rules: usize,
    empty: usize,
    invalid: usize,
    raw: usize,
    cosmetic: usize,
    comment: usize,
    network: usize,
    validation_errors: usize,
    validation_warnings: usize,
}

struct Arguments {
    file: String,
    mode: String,
    platform: String,
    max_bytes: usize,
    max_lines: usize,
}

struct Report {
    category: &'static str,
    round_trip_exact: Option<bool>,
    line_endings: [usize; 3],
    counts: Counts,
    diagnostics: BTreeMap<String, usize>,
    panic_count: usize,
    bytes: usize,
    lines: usize,
}

impl Report {
    fn unsupported(diagnostic: &str, bytes: usize, lines: usize) -> Self {
        let mut diagnostics = BTreeMap::new();
        diagnostics.insert(diagnostic.to_owned(), 1);
        Self {
            category: "unsupported",
            round_trip_exact: None,
            line_endings: [0; 3],
            counts: Counts::default(),
            diagnostics,
            panic_count: 0,
            bytes,
            lines,
        }
    }
}

fn parse_arguments() -> Result<Arguments, ()> {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let mut file = None;
    let mut mode = None;
    let mut platform = None;
    let mut max_bytes = None;
    let mut max_lines = None;
    let mut index = 0;
    while index < args.len() {
        let name = args[index].as_str();
        index += 1;
        let value = args.get(index).ok_or(())?;
        index += 1;
        match name {
            "--file" => file = Some(value.clone()),
            "--mode" => mode = Some(value.clone()),
            "--platform" => platform = Some(value.clone()),
            "--max-bytes" => max_bytes = Some(value.parse().map_err(|_| ())?),
            "--max-lines" => max_lines = Some(value.parse().map_err(|_| ())?),
            _ => return Err(()),
        }
    }
    let arguments = Arguments {
        file: file.ok_or(())?,
        mode: mode.ok_or(())?,
        platform: platform.ok_or(())?,
        max_bytes: max_bytes.ok_or(())?,
        max_lines: max_lines.ok_or(())?,
    };
    if !matches!(arguments.mode.as_str(), "strict" | "tolerant")
        || !matches!(
            arguments.platform.as_str(),
            "adguard" | "ubo" | "abp" | "brave"
        )
        || arguments.max_bytes == 0
        || arguments.max_bytes > MAX_FILE_BYTES
        || arguments.max_lines == 0
        || arguments.max_lines > MAX_FILE_LINES
    {
        return Err(());
    }
    Ok(arguments)
}

fn platform(value: &str) -> SpecificPlatform {
    match value {
        "adguard" => SpecificPlatform::AdgExtChrome,
        "ubo" => SpecificPlatform::UboExtChrome,
        "abp" => SpecificPlatform::AbpExtChrome,
        "brave" => SpecificPlatform::BraveOsLinux,
        _ => unreachable!("platform arguments are validated"),
    }
}

fn line_metrics(bytes: &[u8], limit: usize) -> ([usize; 3], usize, bool) {
    let mut endings = [0; 3];
    let mut index = 0;
    while index < bytes.len() {
        match bytes[index] {
            b'\r' if bytes.get(index + 1) == Some(&b'\n') => {
                if endings.iter().sum::<usize>() >= limit {
                    return (endings, limit, true);
                }
                endings[0] += 1;
                index += 2;
            }
            b'\n' => {
                if endings.iter().sum::<usize>() >= limit {
                    return (endings, limit, true);
                }
                endings[1] += 1;
                index += 1;
            }
            b'\r' => {
                if endings.iter().sum::<usize>() >= limit {
                    return (endings, limit, true);
                }
                endings[2] += 1;
                index += 1;
            }
            _ => index += 1,
        }
    }
    let endings_count: usize = endings.iter().sum();
    let unterminated = bytes
        .last()
        .is_some_and(|byte| !matches!(byte, b'\r' | b'\n'));
    if unterminated && endings_count >= limit {
        (endings, limit, true)
    } else {
        (endings, endings_count + usize::from(unterminated), false)
    }
}

fn add_diagnostic(
    diagnostics: &mut BTreeMap<String, usize>,
    prefix: &str,
    kind: impl std::fmt::Debug,
) {
    let key = format!("{prefix}_{kind:?}");
    *diagnostics.entry(key).or_default() += 1;
}

fn audit(input: &str, args: &Arguments, endings: [usize; 3], lines: usize) -> Report {
    let mut diagnostics = BTreeMap::new();
    let mut counts = Counts::default();
    let parser = ParserOptions {
        include_locations: false,
        ..ParserOptions::default()
    };
    let options = FilterListParseOptions {
        parser,
        tolerant: args.mode == "tolerant",
    };
    let list = match FilterListPipeline::default().parse_with_options(input, &options) {
        Ok(list) => list,
        Err(error) => {
            add_diagnostic(&mut diagnostics, "parse", error.kind());
            return Report {
                category: if matches!(
                    error.kind(),
                    ParseErrorKind::UnsupportedSyntax | ParseErrorKind::CapacityOverflow
                ) {
                    "unsupported"
                } else {
                    "rejected"
                },
                round_trip_exact: None,
                line_endings: endings,
                counts,
                diagnostics,
                panic_count: 0,
                bytes: input.len(),
                lines,
            };
        }
    };
    counts.rules = list.children.len();
    let mut unsupported = false;
    let mut rejected = false;
    for rule in &list.children {
        match rule {
            Rule::Empty(_) => counts.empty += 1,
            Rule::Raw(_) => counts.raw += 1,
            Rule::Cosmetic(_) => counts.cosmetic += 1,
            Rule::Comment(_) => counts.comment += 1,
            Rule::Network(_) => counts.network += 1,
            Rule::Invalid(rule) => {
                counts.invalid += 1;
                add_diagnostic(&mut diagnostics, "parse", rule.error.kind());
                if matches!(
                    rule.error.kind(),
                    ParseErrorKind::UnsupportedSyntax | ParseErrorKind::CapacityOverflow
                ) {
                    unsupported = true;
                } else {
                    rejected = true;
                }
            }
            _ => {}
        }
    }
    let generated = match FilterListGenerator::generate(&list) {
        Ok(generated) => Some(generated),
        Err(error) => {
            add_diagnostic(&mut diagnostics, "generation", error.kind());
            unsupported = true;
            None
        }
    };
    let validation =
        FilterListValidator::validate(&list, &ValidationOptions::new(platform(&args.platform)));
    counts.validation_errors = validation.errors.len();
    counts.validation_warnings = validation.warnings.len();
    for error in &validation.errors {
        add_diagnostic(&mut diagnostics, "validation", error.kind());
    }
    for warning in &validation.warnings {
        add_diagnostic(&mut diagnostics, "warning", warning.kind());
    }
    if !validation.errors.is_empty() && counts.invalid == 0 {
        unsupported = true;
    }
    let round_trip_exact = generated.as_deref().map(|generated| generated == input);
    if round_trip_exact == Some(false) {
        *diagnostics
            .entry("round_trip_Mismatch".to_owned())
            .or_default() += 1;
        unsupported = true;
    }
    Report {
        category: if unsupported {
            "unsupported"
        } else if rejected {
            "rejected"
        } else {
            "accepted"
        },
        round_trip_exact,
        line_endings: endings,
        counts,
        diagnostics,
        panic_count: 0,
        bytes: input.len(),
        lines,
    }
}

fn run(args: Arguments) -> Report {
    let file = match File::open(&args.file) {
        Ok(file) => file,
        Err(_) => return Report::unsupported("worker_io", 0, 0),
    };
    let file_size = match file.metadata() {
        Ok(metadata) => metadata.len(),
        Err(_) => return Report::unsupported("worker_io", 0, 0),
    };
    if file_size > u64::try_from(args.max_bytes).expect("validated byte limit") {
        return Report::unsupported("byte_limit", 0, 0);
    }
    let mut bytes = Vec::new();
    if file
        .take(u64::try_from(args.max_bytes).expect("validated byte limit"))
        .read_to_end(&mut bytes)
        .is_err()
    {
        return Report::unsupported("worker_io", 0, 0);
    }
    if bytes.len() > args.max_bytes {
        return Report::unsupported("byte_limit", args.max_bytes, 0);
    }
    let (endings, lines, line_limit) = line_metrics(&bytes, args.max_lines);
    if line_limit {
        let mut report = Report::unsupported("line_limit", bytes.len(), lines);
        report.line_endings = endings;
        return report;
    }
    let input = match std::str::from_utf8(&bytes) {
        Ok(input) => input,
        Err(_) => {
            let mut report = Report::unsupported("invalid_utf8", bytes.len(), lines);
            report.line_endings = endings;
            return report;
        }
    };
    audit(input, &args, endings, lines)
}

fn json_object(values: &BTreeMap<String, usize>) -> String {
    values
        .iter()
        .map(|(key, value)| format!("\"{key}\":{value}"))
        .collect::<Vec<_>>()
        .join(",")
}

fn print_report(report: &Report, mode: &str) {
    let round_trip = report
        .round_trip_exact
        .map_or_else(|| "null".to_owned(), |value| value.to_string());
    let counts = &report.counts;
    println!(
        concat!(
            "{{\"category\":\"{}\",\"parser_mode\":\"{}\",\"round_trip_exact\":{},",
            "\"line_endings\":{{\"crlf\":{},\"lf\":{},\"cr\":{}}},",
            "\"counts\":{{\"rules\":{},\"empty\":{},\"invalid\":{},\"raw\":{},",
            "\"cosmetic\":{},\"comment\":{},\"network\":{},\"validation_errors\":{},",
            "\"validation_warnings\":{}}},\"diagnostics\":{{{}}},",
            "\"panic_count\":{},\"work\":{{\"bytes\":{},\"lines\":{}}}}}"
        ),
        report.category,
        mode,
        round_trip,
        report.line_endings[0],
        report.line_endings[1],
        report.line_endings[2],
        counts.rules,
        counts.empty,
        counts.invalid,
        counts.raw,
        counts.cosmetic,
        counts.comment,
        counts.network,
        counts.validation_errors,
        counts.validation_warnings,
        json_object(&report.diagnostics),
        report.panic_count,
        report.bytes,
        report.lines,
    );
}

fn main() {
    std::panic::set_hook(Box::new(|_| {}));
    let args = match parse_arguments() {
        Ok(args) => args,
        Err(()) => {
            print_report(
                &Report::unsupported("worker_configuration", 0, 0),
                "invalid",
            );
            return;
        }
    };
    let mode = args.mode.clone();
    let report = match catch_unwind(AssertUnwindSafe(|| run(args))) {
        Ok(report) => report,
        Err(_) => {
            let mut report = Report::unsupported("panic", 0, 0);
            report.panic_count = 1;
            report
        }
    };
    print_report(&report, &mode);
}
