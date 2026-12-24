/*!
Configuration module for Dalfox.

Responsibilities:
- Resolve config directory using XDG Base Directory spec or HOME fallback
- Load configuration from TOML or JSON with precedence: TOML > JSON
- If the directory or file does not exist, create it (default to TOML), then load
- Expose a structure that maps to most Dalfox flags so users can predefine them
- Provide helpers to overlay config onto ScanArgs (caller controls precedence)

Notes:
- Search order for config base dir:
  1) $XDG_CONFIG_HOME/dalfox
  2) $HOME/.config/dalfox ($USERPROFILE/.config/dalfox when $HOME is unset)
- File preference in a base dir: config.toml first, then config.json
- Auto-create directory and a TOML template if no config exists.
*/

use serde::de::{MapAccess, Visitor, value::MapAccessDeserializer};
use serde::{Deserialize, Deserializer, Serialize};
use std::env;
use std::fs;
use std::io;
use std::marker::PhantomData;
use std::path::{Path, PathBuf};

#[derive(Debug, Clone)]
pub struct LoadResult {
    pub config: Config,
    pub path: PathBuf,
    // Whether a new config file was created on this load
    pub created: bool,
    /// Keys in the file that no `Config` field reads (`scan.header` for
    /// `scan.headers`). Serde drops them without a word, so a typo'd setting
    /// silently does nothing; the caller warns about each one.
    pub unknown_keys: Vec<String>,
}

/// Dotted paths of the keys in `raw` that `Config` does not define.
fn unknown_keys(raw: &serde_json::Value) -> Vec<String> {
    let known = serde_json::to_value(Config {
        scan: Some(ScanConfig::default()),
    })
    .unwrap_or_default();
    let (Some(raw), Some(known)) = (raw.as_object(), known.as_object()) else {
        return Vec::new();
    };
    let mut out = Vec::new();
    for (key, value) in raw {
        match known.get(key).and_then(|k| k.as_object()) {
            None => out.push(key.clone()),
            Some(fields) => out.extend(
                value
                    .as_object()
                    .into_iter()
                    .flat_map(|m| m.keys())
                    .filter(|k| !fields.contains_key(*k))
                    .map(|k| format!("{key}.{k}")),
            ),
        }
    }
    out
}

/// Deserialize a config table with named fields. Serde's derived struct
/// visitors also accept positional arrays, which don't belong to the format.
struct NamedFields<T>(T);

impl<'de, T: Deserialize<'de>> Deserialize<'de> for NamedFields<T> {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct NamedFieldsVisitor<T>(PhantomData<T>);

        impl<'de, T: Deserialize<'de>> Visitor<'de> for NamedFieldsVisitor<T> {
            type Value = NamedFields<T>;

            fn expecting(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                formatter.write_str("a config table with named fields")
            }

            fn visit_map<M: MapAccess<'de>>(self, map: M) -> Result<Self::Value, M::Error> {
                T::deserialize(MapAccessDeserializer::new(map)).map(NamedFields)
            }
        }

        deserializer.deserialize_map(NamedFieldsVisitor(PhantomData))
    }
}

fn deserialize_scan_config<'de, D: Deserializer<'de>>(
    deserializer: D,
) -> Result<Option<ScanConfig>, D::Error> {
    Option::<NamedFields<ScanConfig>>::deserialize(deserializer)
        .map(|scan| scan.map(|NamedFields(scan)| scan))
}

/// Parse `content` as JSON or TOML, trying the format `is_json` names first.
/// The error names the preferred format and the line / column that failed —
/// a single mistyped value fails the whole file, so the operator has to be
/// told where. Not the parser's own message: that quotes the offending value,
/// and a mistyped `headers` / `proxy` would print its credential to the log.
fn parse_config(content: &str, is_json: bool) -> Result<(Config, Vec<String>), String> {
    let content = content.strip_prefix('\u{feff}').unwrap_or(content);
    let at = |kind: &str, line: usize, col: usize| {
        format!(
            "invalid {kind} config at line {line}, column {col} (syntax error or wrong value type)"
        )
    };
    let json = || {
        serde_json::from_str::<NamedFields<Config>>(content)
            .map(|NamedFields(config)| (config, serde_json::from_str(content).unwrap_or_default()))
            .map_err(|e| at("JSON", e.line(), e.column()))
    };
    let toml = || {
        toml::from_str::<Config>(content)
            .map(|c| (c, toml::from_str(content).unwrap_or_default()))
            .map_err(|e| {
                let offset = content.floor_char_boundary(e.span().map_or(0, |s| s.start));
                let before = &content[..offset];
                let line = before.matches('\n').count() + 1;
                let col = before.rsplit('\n').next().unwrap_or("").chars().count() + 1;
                at("TOML", line, col)
            })
    };
    let (config, raw): (Config, serde_json::Value) = if is_json {
        json().or_else(|e| toml().map_err(|_| e))
    } else {
        toml().or_else(|e| json().map_err(|_| e))
    }?;
    Ok((config, unknown_keys(&raw)))
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct Config {
    // Expand with more top-level settings if needed (e.g., logging)
    #[serde(default, deserialize_with = "deserialize_scan_config")]
    pub scan: Option<ScanConfig>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct ScanConfig {
    // INPUT
    pub input_type: Option<String>,
    /// `--base-url`: where an `openapi` / `postman` input's API lives.
    pub base_url: Option<String>,
    pub dedup_urls: Option<String>,
    /// `--state-file`: path of the resume state file. CLI only — the server /
    /// MCP job model has its own per-job lifecycle and never resumes a
    /// previous process's scan.
    pub state_file: Option<String>,
    // OUTPUT
    pub format: Option<String>,
    pub output: Option<String>,
    pub include_request: Option<bool>,
    pub include_response: Option<bool>,
    pub include_all: Option<bool>,
    pub silence: Option<bool>,
    pub dry_run: Option<bool>,
    pub stream_findings: Option<bool>,
    pub poc_type: Option<String>,
    pub limit: Option<usize>,
    pub limit_result_type: Option<String>,
    pub only_poc: Option<Vec<String>>,
    pub baseline: Option<String>,
    pub baseline_mode: Option<String>,
    pub min_confidence: Option<String>,
    pub tier_model: Option<String>,
    pub fail_on: Option<String>,
    pub no_color: Option<bool>,
    // TARGETS
    pub param: Option<Vec<String>>,
    pub data: Option<String>,
    pub headers: Option<Vec<String>>,
    pub cookies: Option<Vec<String>>,
    pub method: Option<String>,
    pub user_agent: Option<String>,
    pub cookie_from_raw: Option<String>,
    // SESSION
    pub session_check: Option<String>,
    pub session_check_url: Option<String>,
    pub on_session_loss: Option<String>,
    // SCOPE
    pub include_url: Option<Vec<String>>,
    pub exclude_url: Option<Vec<String>>,
    pub ignore_param: Option<Vec<String>>,
    pub out_of_scope: Option<Vec<String>>,
    pub out_of_scope_file: Option<String>,
    // PARAMETER DISCOVERY
    pub only_discovery: Option<bool>,
    pub skip_discovery: Option<bool>,
    pub skip_reflection_header: Option<bool>,
    pub skip_reflection_cookie: Option<bool>,
    pub skip_reflection_path: Option<bool>,
    // PARAMETER MINING
    pub mining_dict_word: Option<String>,
    pub remote_wordlists: Option<Vec<String>>,
    pub skip_mining: Option<bool>,
    pub skip_mining_dict: Option<bool>,
    pub skip_mining_dom: Option<bool>,
    // NETWORK
    pub timeout: Option<u64>,
    pub scan_timeout: Option<u64>,
    pub delay: Option<u64>,
    pub rate_limit: Option<u32>,
    pub retries: Option<u32>,
    pub retry_delay: Option<u64>,
    pub proxy: Option<String>,
    /// Skip TLS/SSL certificate verification. Omitted (None) keeps the
    /// scanner default of `true` (insecure); set `false` to enforce
    /// certificate validation.
    pub insecure: Option<bool>,
    pub follow_redirects: Option<bool>,
    pub ignore_return: Option<Vec<u16>>,
    // ENGINE
    pub workers: Option<usize>,
    pub max_concurrent_targets: Option<usize>,
    pub max_targets_per_host: Option<usize>,
    // XSS SCANNING
    pub encoders: Option<Vec<String>>,
    pub remote_payloads: Option<Vec<String>>,
    pub custom_blind_xss_payload: Option<String>,
    pub blind_callback_url: Option<String>,
    /// OOB/OAST (interactsh) blind XSS. `blind_oob` mirrors `--blind-oob`:
    /// `Some([])` enables with default public servers, `Some([..])` names them.
    pub blind_oob: Option<Vec<String>>,
    pub blind_oob_secret: Option<String>,
    pub blind_oob_wait: Option<u64>,
    pub custom_payload: Option<String>,
    pub only_custom_payload: Option<bool>,
    pub inject_marker: Option<String>,
    pub custom_alert_value: Option<String>,
    pub custom_alert_type: Option<String>,
    pub skip_xss_scanning: Option<bool>,
    pub max_payloads_per_param: Option<usize>,
    pub deep_scan: Option<bool>,
    pub sxss: Option<bool>,
    /// One URL or a list (`--sxss-url` repeats).
    #[serde(default, deserialize_with = "string_or_list")]
    pub sxss_url: Option<Vec<String>>,
    pub sxss_method: Option<String>,
    pub sxss_retries: Option<u32>,
    pub skip_ast_analysis: Option<bool>,
    pub analyze_external_js: Option<bool>,
    pub detect_outdated_libs: Option<bool>,
    // HPP
    pub hpp: Option<bool>,
    // WAF
    pub waf_bypass: Option<String>,
    pub skip_waf_probe: Option<bool>,
    pub force_waf: Option<String>,
    pub waf_evasion: Option<bool>,
    pub waf_min_confidence: Option<f32>,
    // LOGGING/DEBUG
    pub debug: Option<bool>,
}

/// Apply one config-file value to a `ScanArgs` field unless the operator
/// already settled it on the command line.
///
/// Each arm names the sentinel that means "the operator said nothing" for that
/// field's shape. Only [`apply_cfg!(explicit …)`](apply_cfg) needs
/// [`ExplicitArgs`](crate::cmd::scan::ExplicitArgs); the others read a value the
/// command line cannot forge — `Option::None`, an empty `Vec`, a `false` flag
/// whose default is `false`.
///
/// Both `explicit` arms derive the `was_explicit` id from the *assigned* field
/// with `stringify!`, so a guard can no longer name a different flag than the
/// one it protects (`!args.was_explicit("poc_type")` in front of
/// `args.format = …` was a real hazard, previously caught only by a test that
/// re-parsed this function's source text).
macro_rules! apply_cfg {
    // A `--flag` whose default is `false`: still `false` means untouched.
    (flag $($cfg:ident).+ => $($arg:ident).+) => {
        if let Some(v) = $($cfg).+
            && !$($arg).+
        {
            $($arg).+ = v;
        }
    };
    // An `Option` field: `None` means untouched. `Copy` value.
    (opt $($cfg:ident).+ => $($arg:ident).+) => {
        if let Some(v) = $($cfg).+
            && $($arg).+.is_none()
        {
            $($arg).+ = Some(v);
        }
    };
    // An `Option` field holding a value that must be cloned.
    (opt_clone $($cfg:ident).+ => $($arg:ident).+) => {
        if let Some(v) = &$($cfg).+
            && $($arg).+.is_none()
        {
            $($arg).+ = Some(v.clone());
        }
    };
    // A `Vec` field: empty means untouched.
    (vec $($cfg:ident).+ => $($arg:ident).+) => {
        if let Some(v) = &$($cfg).+
            && $($arg).+.is_empty()
        {
            $($arg).+ = v.clone();
        }
    };
    // A field whose value cannot carry its own "untouched" sentinel, so the
    // answer comes from clap's `ValueSource`. `Copy` value.
    (explicit $($cfg:ident).+ => $args:ident.$field:ident) => {
        if let Some(v) = $($cfg).+
            && !$args.was_explicit(stringify!($field))
        {
            $args.$field = v;
        }
    };
    // Same, for a value that must be cloned.
    (explicit_clone $($cfg:ident).+ => $args:ident.$field:ident) => {
        if let Some(v) = &$($cfg).+
            && !$args.was_explicit(stringify!($field))
        {
            $args.$field = v.clone();
        }
    };
}

impl Config {
    /// Overlay config-file values onto `args`, filling only what the operator
    /// left alone. Implements `CLI flag > config file > built-in default`.
    ///
    /// **Guard on `!args.was_explicit("<field>")`, never on the field's value.**
    /// A value-comparison guard (`args.workers == DEFAULT_WORKERS`) cannot tell
    /// "untouched" from "typed with the value that happens to be the default",
    /// so it silently lets the config win over `--workers 50` / `--method GET`.
    /// That was the bug across 22 flags; `ExplicitArgs` records the answer from
    /// clap's `ValueSource` instead. `was_explicit` takes the clap argument id,
    /// which is the `ScanArgs` field name.
    ///
    /// The only guards that may key on the value are the ones a command line
    /// cannot forge: `Option::is_none()`, `Vec::is_empty()`, and `!bool` for a
    /// flag whose default is `false` — in each case the sentinel *is*
    /// "the operator said nothing".
    ///
    /// `every_was_explicit_id_is_a_real_clap_argument` in `config::tests` reads
    /// this function's body and fails if an id here does not name a real clap
    /// argument, or does not match the field the same block assigns.
    pub(crate) fn apply_to_scan_args_if_default(&self, args: &mut crate::cmd::scan::ScanArgs) {
        if let Some(scan) = &self.scan {
            // INPUT
            apply_cfg!(explicit_clone scan.input_type => args.input_type);
            apply_cfg!(opt_clone scan.base_url => args.base_url);
            apply_cfg!(opt_clone scan.state_file => args.state_file);
            apply_cfg!(opt_clone scan.dedup_urls => args.dedup_urls);

            // OUTPUT
            apply_cfg!(explicit_clone scan.format => args.format);
            apply_cfg!(opt_clone scan.output => args.output);
            apply_cfg!(flag scan.include_request => args.include_request);
            apply_cfg!(flag scan.include_response => args.include_response);
            apply_cfg!(flag scan.include_all => args.include_all);
            apply_cfg!(flag scan.silence => args.silence);
            apply_cfg!(flag scan.dry_run => args.dry_run);
            apply_cfg!(flag scan.stream_findings => args.stream_findings);
            apply_cfg!(explicit_clone scan.poc_type => args.poc_type);
            apply_cfg!(opt scan.limit => args.limit);
            apply_cfg!(explicit_clone scan.limit_result_type => args.limit_result_type);
            apply_cfg!(vec scan.only_poc => args.only_poc);
            apply_cfg!(opt_clone scan.baseline => args.baseline);
            apply_cfg!(opt_clone scan.baseline_mode => args.baseline_mode_arg);
            apply_cfg!(opt_clone scan.min_confidence => args.min_confidence);
            apply_cfg!(opt_clone scan.tier_model => args.tier_model);
            apply_cfg!(opt_clone scan.fail_on => args.fail_on);
            apply_cfg!(flag scan.no_color => args.no_color);
            // Map debug conservatively: only set when CLI didn't enable it (global false)
            if let Some(v) = scan.debug
                && !crate::DEBUG.load(std::sync::atomic::Ordering::Relaxed)
            {
                crate::DEBUG.store(v, std::sync::atomic::Ordering::Relaxed);
            }

            // TARGETS
            apply_cfg!(vec scan.param => args.param);
            apply_cfg!(opt_clone scan.data => args.data);
            apply_cfg!(vec scan.headers => args.headers);
            apply_cfg!(vec scan.cookies => args.cookies);
            apply_cfg!(explicit_clone scan.method => args.method);
            apply_cfg!(opt_clone scan.user_agent => args.user_agent);
            // PARAMETER DISCOVERY (default mapping)
            apply_cfg!(flag scan.skip_reflection_path => args.skip_reflection_path);
            apply_cfg!(opt_clone scan.cookie_from_raw => args.cookie_from_raw);

            // SESSION (if_default)
            apply_cfg!(opt_clone scan.session_check => args.session_check);
            apply_cfg!(opt_clone scan.session_check_url => args.session_check_url);
            apply_cfg!(opt_clone scan.on_session_loss => args.on_session_loss_arg);

            // SCOPE (if_default)
            apply_cfg!(vec scan.include_url => args.include_url);
            apply_cfg!(vec scan.exclude_url => args.exclude_url);
            apply_cfg!(vec scan.ignore_param => args.ignore_param);
            apply_cfg!(vec scan.out_of_scope => args.out_of_scope);
            apply_cfg!(opt_clone scan.out_of_scope_file => args.out_of_scope_file);

            // PARAMETER DISCOVERY
            apply_cfg!(flag scan.only_discovery => args.only_discovery);
            apply_cfg!(flag scan.skip_discovery => args.skip_discovery);
            apply_cfg!(flag scan.skip_reflection_header => args.skip_reflection_header);
            apply_cfg!(flag scan.skip_reflection_cookie => args.skip_reflection_cookie);

            // PARAMETER MINING
            apply_cfg!(opt_clone scan.mining_dict_word => args.mining_dict_word);
            apply_cfg!(vec scan.remote_wordlists => args.remote_wordlists);
            apply_cfg!(flag scan.skip_mining => args.skip_mining);
            apply_cfg!(flag scan.skip_mining_dict => args.skip_mining_dict);
            apply_cfg!(flag scan.skip_mining_dom => args.skip_mining_dom);

            // NETWORK
            apply_cfg!(explicit scan.timeout => args.timeout);
            apply_cfg!(explicit scan.scan_timeout => args.scan_timeout);
            apply_cfg!(explicit scan.delay => args.delay);
            apply_cfg!(explicit scan.rate_limit => args.rate_limit);
            apply_cfg!(explicit scan.retries => args.retries);
            apply_cfg!(explicit scan.retry_delay => args.retry_delay);
            apply_cfg!(opt_clone scan.proxy => args.proxy);
            // `insecure` is `None` unless the user passed `--insecure[=…]`, so
            // config only applies when the flag was left off. An explicit CLI
            // value — `--insecure=true` *or* `--insecure=false` — is `Some(_)`
            // and therefore always wins over the config file, in either
            // direction. (A plain `bool` couldn't express this: it can't tell
            // an explicit `--insecure=true` apart from the default.)
            apply_cfg!(opt scan.insecure => args.insecure);
            apply_cfg!(flag scan.follow_redirects => args.follow_redirects);
            apply_cfg!(vec scan.ignore_return => args.ignore_return);

            // ENGINE
            apply_cfg!(explicit scan.workers => args.workers);
            apply_cfg!(explicit scan.max_concurrent_targets => args.max_concurrent_targets);
            apply_cfg!(explicit scan.max_targets_per_host => args.max_targets_per_host);

            // XSS SCANNING
            apply_cfg!(explicit_clone scan.encoders => args.encoders);
            apply_cfg!(vec scan.remote_payloads => args.remote_payloads);
            apply_cfg!(opt_clone scan.custom_blind_xss_payload => args.custom_blind_xss_payload);
            apply_cfg!(opt_clone scan.blind_callback_url => args.blind_callback_url);
            apply_cfg!(opt_clone scan.blind_oob => args.oob.blind_oob);
            apply_cfg!(opt_clone scan.blind_oob_secret => args.oob.blind_oob_secret);
            apply_cfg!(opt scan.blind_oob_wait => args.oob.blind_oob_wait);
            apply_cfg!(opt_clone scan.custom_payload => args.custom_payload);
            apply_cfg!(flag scan.only_custom_payload => args.only_custom_payload);
            apply_cfg!(opt_clone scan.inject_marker => args.inject_marker);
            apply_cfg!(explicit_clone scan.custom_alert_value => args.custom_alert_value);
            apply_cfg!(explicit_clone scan.custom_alert_type => args.custom_alert_type);
            apply_cfg!(flag scan.skip_xss_scanning => args.skip_xss_scanning);
            apply_cfg!(explicit scan.max_payloads_per_param => args.max_payloads_per_param);
            apply_cfg!(flag scan.deep_scan => args.deep_scan);
            apply_cfg!(flag scan.sxss => args.sxss);
            apply_cfg!(vec scan.sxss_url => args.sxss_url);
            apply_cfg!(explicit_clone scan.sxss_method => args.sxss_method);
            apply_cfg!(explicit scan.sxss_retries => args.sxss_retries);
            apply_cfg!(flag scan.skip_ast_analysis => args.skip_ast_analysis);
            apply_cfg!(flag scan.analyze_external_js => args.analyze_external_js);
            apply_cfg!(flag scan.detect_outdated_libs => args.detect_outdated_libs);
            apply_cfg!(flag scan.hpp => args.hpp);
            // WAF
            apply_cfg!(explicit_clone scan.waf_bypass => args.waf_bypass);
            apply_cfg!(flag scan.skip_waf_probe => args.skip_waf_probe);
            apply_cfg!(opt_clone scan.force_waf => args.force_waf);
            apply_cfg!(flag scan.waf_evasion => args.waf_evasion);
            apply_cfg!(explicit scan.waf_min_confidence => args.waf_min_confidence);
        }
    }

    /// Normalize and validate config values that the CLI would otherwise
    /// normalize or reject through clap value-parsers. See
    /// [`ScanConfig::normalize_and_validate`]; returns human-readable warnings
    /// for the caller to surface (empty when the config is clean).
    pub fn normalize_and_validate(&mut self) -> Vec<String> {
        match self.scan.as_mut() {
            Some(scan) => scan.normalize_and_validate(),
            None => Vec::new(),
        }
    }
}

/// A config value written as one string or as a list of strings.
fn string_or_list<'de, D: serde::Deserializer<'de>>(d: D) -> Result<Option<Vec<String>>, D::Error> {
    #[derive(Deserialize)]
    #[serde(untagged)]
    enum OneOrMany {
        One(String),
        Many(Vec<String>),
    }
    Ok(Option::<OneOrMany>::deserialize(d)?.map(|v| match v {
        OneOrMany::One(s) => vec![s],
        OneOrMany::Many(v) => v,
    }))
}

/// Reset `field` to `None` (falling back to the built-in default) and record a
/// warning when its value is not one of `allowed`. Mirrors clap's
/// `PossibleValuesParser` for the config-file path, which bypasses clap.
fn reject_unless_allowed(
    field: &mut Option<String>,
    allowed: &[&str],
    name: &str,
    warnings: &mut Vec<String>,
) {
    if let Some(v) = field
        && !allowed.contains(&v.as_str())
    {
        warnings.push(format!(
            "config {name}: '{v}' is not a valid value (expected one of: {}); ignoring",
            allowed.join(", ")
        ));
        *field = None;
    }
}

/// List variant of [`reject_unless_allowed`]: if any element is invalid, drop
/// the whole list back to `None` (a partially-applied list would be surprising)
/// and warn, naming the offending values.
fn reject_list_unless_allowed(
    field: &mut Option<Vec<String>>,
    allowed: &[&str],
    name: &str,
    warnings: &mut Vec<String>,
) {
    if let Some(list) = field {
        let invalid: Vec<String> = list
            .iter()
            .filter(|v| !allowed.contains(&v.as_str()))
            .cloned()
            .collect();
        if !invalid.is_empty() {
            warnings.push(format!(
                "config {name}: invalid value(s) [{}] (expected each of: {}); ignoring",
                invalid.join(", "),
                allowed.join(", ")
            ));
            *field = None;
        }
    }
}

impl ScanConfig {
    /// Normalize and validate the free-form string / numeric fields that the
    /// CLI would otherwise route through clap value-parsers (`--format`,
    /// `--method`, `--limit`, …). A config file is deserialized straight into
    /// this struct and never sees clap, so without this pass an invalid value
    /// is copied verbatim into [`crate::cmd::scan::ScanArgs`] and silently
    /// misbehaves — a lowercase `method = "post"` breaks the `== "POST"`
    /// comparisons that drive discovery, `format = "xml"` falls through to a
    /// degraded output writer, and `limit = 0` resurrects the old "show no
    /// findings" behavior clap now rejects outright.
    ///
    /// Each invalid field is reset to `None` so it falls back to the built-in
    /// default instead of corrupting the scan, and a human-readable warning is
    /// returned for the caller to surface (empty vec == clean). `method` and
    /// `force_waf` are additionally normalized in place (upper / lower-cased)
    /// exactly as their CLI parsers do, so a valid-but-differently-cased value
    /// is accepted rather than dropped.
    pub fn normalize_and_validate(&mut self) -> Vec<String> {
        use crate::cmd::scan;
        let mut warnings = Vec::new();

        // URL values can carry credentials. Keep the parser's validation and
        // normalization, but do not copy its value-bearing error into logs.
        match self.base_url.as_deref().map(scan::parse_base_url_arg) {
            Some(Ok(url)) => self.base_url = Some(url),
            Some(Err(_)) => {
                warnings.push(
                    "config scan.base_url: expected an absolute HTTP(S) URL; ignoring".to_string(),
                );
                self.base_url = None;
            }
            None => {}
        }

        // Fields with a clap value-parser of their own, run here because a
        // config value never passes through clap: `method` / `sxss_method` are
        // upper-cased (a lowercase `post` would break the case-sensitive method
        // comparisons downstream) and `force_waf` lower-cased and checked
        // against the known WAF aliases (a typo would otherwise fall into the
        // silent `WafType::Unknown` bucket that skips targeted bypasses).
        type ArgParser = fn(&str) -> std::result::Result<String, String>;
        let parsed: [(&mut Option<String>, ArgParser, &str); 3] = [
            (&mut self.method, scan::parse_http_method_arg, "scan.method"),
            (
                &mut self.sxss_method,
                scan::parse_http_method_arg,
                "scan.sxss_method",
            ),
            (
                &mut self.force_waf,
                scan::parse_force_waf_arg,
                "scan.force_waf",
            ),
        ];
        for (field, parse, name) in parsed {
            match field.as_deref().map(parse) {
                Some(Ok(v)) => *field = Some(v),
                Some(Err(e)) => {
                    warnings.push(format!("config {name}: {e}; ignoring"));
                    *field = None;
                }
                None => {}
            }
        }

        // Single-value enum fields validated against clap's possible values.
        for (field, allowed, name) in [
            (
                &mut self.input_type,
                scan::INPUT_TYPE_VALUES,
                "scan.input_type",
            ),
            (&mut self.format, scan::FORMAT_VALUES, "scan.format"),
            (&mut self.poc_type, scan::POC_TYPE_VALUES, "scan.poc_type"),
            (
                &mut self.limit_result_type,
                scan::LIMIT_RESULT_TYPE_VALUES,
                "scan.limit_result_type",
            ),
            (
                &mut self.baseline_mode,
                scan::BASELINE_MODE_VALUES,
                "scan.baseline_mode",
            ),
            (
                &mut self.min_confidence,
                scan::MIN_CONFIDENCE_VALUES,
                "scan.min_confidence",
            ),
            (&mut self.fail_on, scan::FAIL_ON_VALUES, "scan.fail_on"),
            (
                &mut self.tier_model,
                scan::TIER_MODEL_VALUES,
                "scan.tier_model",
            ),
            (
                &mut self.custom_alert_type,
                scan::CUSTOM_ALERT_TYPE_VALUES,
                "scan.custom_alert_type",
            ),
            (
                &mut self.dedup_urls,
                scan::DEDUP_URLS_VALUES,
                "scan.dedup_urls",
            ),
            (
                &mut self.waf_bypass,
                scan::WAF_BYPASS_VALUES,
                "scan.waf_bypass",
            ),
            (
                &mut self.on_session_loss,
                scan::ON_SESSION_LOSS_VALUES,
                "scan.on_session_loss",
            ),
        ] {
            reject_unless_allowed(field, allowed, name, &mut warnings);
        }

        // `session_check` / `inject_marker` — an empty value matches everything:
        // an empty regex reports every probe as a live session, and an empty
        // marker selects every value. The CLI rejects both at startup; a config
        // file skips that check.
        //
        // Only the exact empty string is dropped for `session_check`: a
        // whitespace-only pattern is a real regex, on the CLI and over REST /
        // MCP alike. A marker is trimmed first.
        if self.session_check.as_deref() == Some("") {
            warnings.push("config scan.session_check: empty value; ignoring".to_string());
            self.session_check = None;
        }
        if self
            .inject_marker
            .as_deref()
            .is_some_and(|v| v.trim().is_empty())
        {
            warnings.push("config scan.inject_marker: empty value; ignoring".to_string());
            self.inject_marker = None;
        }

        // `session_check` — compiled on every probe, potentially an hour into
        // the scan. A config file skips clap entirely, so validate the pattern
        // here rather than letting a typo silently report every probe as a
        // dead session (which, under the default `abort`, kills the run).
        if self
            .session_check
            .as_deref()
            .is_some_and(|pattern| regex::Regex::new(pattern).is_err())
        {
            // The regex error Display implementation quotes the pattern.
            warnings.push("config scan.session_check: invalid regex; ignoring".to_string());
            self.session_check = None;
        }

        // `session_check_url` — must be absolute; a relative value would fail
        // to parse at probe time and silently disable the check.
        if self
            .session_check_url
            .as_deref()
            .is_some_and(|url| url::Url::parse(url).is_err())
        {
            warnings.push(
                "config scan.session_check_url: expected an absolute URL; ignoring".to_string(),
            );
            self.session_check_url = None;
        }

        // Comma-delimited enum list fields.
        reject_list_unless_allowed(
            &mut self.only_poc,
            scan::ONLY_POC_VALUES,
            "scan.only_poc",
            &mut warnings,
        );
        reject_list_unless_allowed(
            &mut self.encoders,
            scan::ENCODER_VALUES,
            "scan.encoders",
            &mut warnings,
        );

        // `limit` — clap rejects `--limit 0` ("omit the flag entirely for no
        // cap"); a config `limit = 0` used to mean "show no findings". Treat it
        // as unset (no cap) with a warning so the meaning stays unambiguous.
        if self.limit == Some(0) {
            warnings.push(
                "config scan.limit: 0 is not a valid cap (omit it for no cap); ignoring"
                    .to_string(),
            );
            self.limit = None;
        }

        // NOTE: the `only_custom_payload` / `custom_payload` pairing is
        // deliberately NOT checked here. This validator runs on the config file
        // alone, before CLI args are merged, so rejecting a config
        // `only_custom_payload = true` whose file comes from `--custom-payload`
        // on the command line would silently drop a flag the operator did set.
        // `run_scan` enforces the rule post-merge, where it can see both
        // sources, and errors out rather than running a payload-less scan.

        warnings
    }
}

/// Upper bound on the size of a config file we will read into memory. Config
/// files are tiny in practice; the cap exists so a config path that resolves to
/// a huge / unbounded file (e.g. a symlink to `/dev/zero`) fails fast instead of
/// slurping unboundedly, keeping config loading consistent with every other
/// input surface. Shared with the `--config` CLI path in `main`.
pub const MAX_CONFIG_BYTES: u64 = 1 << 20; // 1 MiB

/// A default-path config file that could not be accessed or parsed.
/// Kept distinct from "no HOME" / "config dir not creatable" so the caller can
/// warn about the former only: those are environment, not a file the operator
/// edited. `detail` is already value-free (see [`parse_config`]).
#[derive(Debug)]
pub struct ConfigFileError {
    pub path: PathBuf,
    pub detail: String,
}

impl std::fmt::Display for ConfigFileError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}: {}", self.path.display(), self.detail)
    }
}

impl std::error::Error for ConfigFileError {}

/// Publish a complete config, returning false if another writer got there first.
/// The named temporary file is private (0600 on Unix) and on the same volume.
fn write_new_config(path: &Path, mut contents: impl io::Read) -> io::Result<bool> {
    #[cfg(not(windows))]
    let parent = path
        .parent()
        .filter(|dir| !dir.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    // The Windows persist call uses native paths directly. Canonicalizing the
    // parent supplies the verbatim prefix for long paths. `absolute` also
    // normalizes the input and rejects embedded NULs before it reaches WinAPI.
    #[cfg(windows)]
    let (canonical_parent, destination) = {
        let invalid_path = || io::Error::new(io::ErrorKind::InvalidInput, "invalid config path");
        let path_bytes = path.as_os_str().as_encoded_bytes();
        if !path
            .file_name()
            .is_some_and(|name| path_bytes.ends_with(name.as_encoded_bytes()))
        {
            return Err(invalid_path());
        }
        let path = std::path::absolute(path)?;
        let (Some(parent), Some(filename)) = (path.parent(), path.file_name()) else {
            return Err(invalid_path());
        };
        let parent = parent.canonicalize()?;
        let destination = parent.join(filename);
        (parent, destination)
    };
    #[cfg(windows)]
    let (parent, path) = (canonical_parent.as_path(), destination.as_path());

    let mut staged = tempfile::Builder::new()
        .prefix(".dalfox-config-")
        .tempfile_in(parent)?;
    io::copy(&mut contents, &mut staged)?;
    staged.as_file().sync_all()?;
    match staged.persist_noclobber(path) {
        Ok(_) => Ok(true),
        Err(err) if err.error.kind() == io::ErrorKind::AlreadyExists => Ok(false),
        Err(err) => Err(err.error),
    }
}

/// Load configuration with the following behavior:
/// - If $XDG_CONFIG_HOME is set and non-empty, use "$XDG_CONFIG_HOME/dalfox"
/// - Otherwise, use "$HOME/.config/dalfox" (falling back to $USERPROFILE when
///   $HOME is unset or empty)
/// - Within the selected base directory, prefer "config.toml" over "config.json"
/// - If neither file exists, create "config.toml" with a commented template and return it as created
pub fn load_or_init() -> Result<LoadResult, Box<dyn std::error::Error>> {
    let base_dir = resolve_config_dir()?;
    fs::create_dir_all(&base_dir)?;

    let toml_path = base_dir.join("config.toml");
    let json_path = base_dir.join("config.json");
    let config_exists = |p: &Path| match fs::symlink_metadata(p) {
        // A symlink is a selected config even when its target cannot be read.
        Ok(_) => Ok(true),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(false),
        Err(e) => Err(ConfigFileError {
            path: p.to_path_buf(),
            detail: e.to_string(),
        }),
    };
    let read = |p: &Path| crate::utils::fs::read_bounded(p, MAX_CONFIG_BYTES, "config file");
    let load_existing = |p: &Path, is_json: bool| {
        read(p)
            .map_err(|e| e.to_string())
            .and_then(|text| parse_config(&text, is_json))
            .map_err(|detail| ConfigFileError {
                path: p.to_path_buf(),
                detail,
            })
    };

    let ((config, unknown_keys), path, created) = if config_exists(&toml_path)? {
        (load_existing(&toml_path, false)?, toml_path, false)
    } else if config_exists(&json_path)? {
        (load_existing(&json_path, true)?, json_path, false)
    } else {
        // Neither exists: create TOML by default
        let config = toml::from_str(DEFAULT_TOML_TEMPLATE)?;
        if write_new_config(&toml_path, DEFAULT_TOML_TEMPLATE.as_bytes())? {
            ((config, Vec::new()), toml_path, true)
        } else {
            (load_existing(&toml_path, false)?, toml_path, false)
        }
    };
    Ok(LoadResult {
        config,
        path,
        created,
        unknown_keys,
    })
}

/// Load an explicit `--config <path>`. A missing file is created
/// from the default template — JSON for a `.json` extension, TOML otherwise —
/// and reported as `created`. An existing file is parsed in the format its
/// extension names first, then the other one.
pub fn load_path(p: &Path) -> Result<LoadResult, Box<dyn std::error::Error>> {
    let creation_error =
        |error: io::Error| io::Error::new(error.kind(), format!("could not be created: {error}"));
    // A dangling symlink is an existing config entry. Read it as such so
    // the caller gets the missing-target error from the read.
    let missing = match fs::symlink_metadata(p) {
        Ok(_) => false,
        Err(error) if error.kind() == io::ErrorKind::NotFound => true,
        Err(error) if error.kind() == io::ErrorKind::NotADirectory => {
            return Err(creation_error(error).into());
        }
        Err(error) => return Err(error.into()),
    };
    if missing {
        let is_json = has_json_extension(p);
        if let Some(parent) = p.parent() {
            fs::create_dir_all(parent).map_err(creation_error)?;
        }
        let template = if is_json {
            DEFAULT_JSON_TEMPLATE
        } else {
            DEFAULT_TOML_TEMPLATE
        };
        let config = if is_json {
            serde_json::from_str(template)?
        } else {
            toml::from_str(template)?
        };
        if write_new_config(p, template.as_bytes()).map_err(creation_error)? {
            return Ok(LoadResult {
                config,
                path: p.to_path_buf(),
                created: true,
                unknown_keys: Vec::new(),
            });
        }
    }
    load_existing_path(p)
}

fn has_json_extension(path: &Path) -> bool {
    path.extension()
        .and_then(|extension| extension.to_str())
        .is_some_and(|extension| extension.eq_ignore_ascii_case("json"))
}

/// Load an explicit configuration without creating missing files or directories.
pub fn load_existing_path(p: &Path) -> Result<LoadResult, Box<dyn std::error::Error>> {
    // Bound the read so `--config /dev/zero` (or any other non-regular file
    // that streams forever) can't hang dalfox indefinitely.
    let content = crate::utils::fs::read_bounded(p, MAX_CONFIG_BYTES, "config file")?;
    let (config, unknown_keys) = parse_config(&content, has_json_extension(p))?;
    Ok(LoadResult {
        config,
        path: p.to_path_buf(),
        created: false,
        unknown_keys,
    })
}

// Resolve the configuration directory:
// - $XDG_CONFIG_HOME/dalfox if XDG_CONFIG_HOME is set and non-blank
// - else .config/dalfox under the first non-empty HOME or USERPROFILE
pub(crate) fn resolve_config_dir() -> Result<PathBuf, io::Error> {
    if let Some(xdg) = env::var_os("XDG_CONFIG_HOME")
        && !xdg.to_str().is_some_and(|value| value.trim().is_empty())
    {
        return Ok(Path::new(&xdg).join("dalfox"));
    }
    let home = env::var_os("HOME")
        .filter(|value| !value.is_empty())
        .or_else(|| env::var_os("USERPROFILE").filter(|value| !value.is_empty()))
        .ok_or_else(|| io::Error::new(io::ErrorKind::NotFound, "HOME/USERPROFILE not set"))?;
    Ok(Path::new(&home).join(".config").join("dalfox"))
}

// A commented TOML template with most flags represented for pre-configuration.
pub const DEFAULT_TOML_TEMPLATE: &str = r#"# Dalfox configuration (TOML)
# Docs: https://github.com/hahwul/dalfox
# Predefine most flags here. CLI flags can override these at runtime.

[scan]
# INPUT
# input_type = "auto"        # auto, url, file, pipe, raw-http (parses raw HTTP request file or literal), har (HAR / proxy export), openapi (OpenAPI 3.x / Swagger 2.0 JSON or YAML), postman (Postman collection v2.1)
# base_url = "https://staging.example.com"  # openapi/postman: scheme+host(+port) for every request, path prefix; the spec server path is appended
# dedup_urls = "exact"       # exact (drop identical URL+method+request content), signature (also collapse URLs differing only in param values), off
# state_file = "scan.state"  # CLI only (not applied by `dalfox server` / MCP); record completed targets and skip them when the scan is re-run

# OUTPUT
# format = "plain"           # plain, json, jsonl, markdown, sarif, toml
# output = "output.txt"
# include_request = false
# include_response = false
# include_all = false          # shorthand for include_request + include_response
# silence = false
# no_color = false           # disable colored output (also honors the NO_COLOR env var)
# dry_run = false            # parse targets + run discovery, report what would be scanned, send no payloads
# debug = false              # enable debug logging (DBG lines)
# stream_findings = false    # emit findings mid-scan instead of after `WRN XSS found N XSS` (plain format only)
# poc_type = "plain"         # plain, curl, httpie, html, http-request
# limit = 100
# limit_result_type = "all"  # which finding types count toward `limit`: all, v (vulnerable), r (reflected), a (AST DOM XSS), i (informational)
# only_poc = ["v", "r"]      # show only these finding types: v (vulnerable), r (reflected), a (AST DOM XSS), i (informational)
# baseline = "baseline.json"  # CLI only (not applied by `dalfox server` / MCP); prior JSON/JSONL report, report only findings new since it
# baseline_mode = "filter"    # filter (drop known findings) or annotate (keep them, mark each `new`)
# min_confidence = "low"      # low (keep every finding) or high (drop low-confidence findings before output and exit code)
# tier_model = "legacy"       # legacy (V/A/R) or confidence (high -> V, low -> R; severity follows tier)
# fail_on = "any"             # any (exit 1 on any finding) or high (exit 1 only on high-confidence findings; all are still reported)

# TARGETS
# param = ["id", "q:query", "auth:header"]
# data = "param=value"
# headers = ["X-Header: value", "Authorization: Bearer ..."]
# cookies = ["a=1", "b=2"]
# method = "GET"
# user_agent = "Dalfox/3"
# cookie_from_raw = "request.txt"

# SESSION (mid-scan session-loss detection; auto-enabled when credentials are supplied)
# session_check = "Sign out"          # regex that must keep matching an authenticated response
# session_check_url = "https://app.example.com/api/me"
# on_session_loss = "abort"           # abort, continue

# SCOPE
# include_url = []
# exclude_url = []
# ignore_param = ["utm_source", "csrf_token"]  # skip these parameters during scanning
# out_of_scope = ["*.cdn.example.com"]         # exclude targets whose domain matches these patterns (supports wildcards)
# out_of_scope_file = "out-of-scope.txt"       # load out-of-scope domain patterns from a file (one per line)

# PARAMETER DISCOVERY
# only_discovery = false          # only run parameter discovery, then stop (skip XSS scanning)
# skip_discovery = false
# skip_reflection_header = false
# skip_reflection_cookie = false
# skip_reflection_path = false

# PARAMETER MINING
# mining_dict_word = "wordlist.txt"
# remote_wordlists = ["burp", "assetnote"]
# skip_mining = false
# skip_mining_dict = false
# skip_mining_dom = false

# NETWORK
# timeout = 10               # seconds (applies to HTTP requests and remote provider fetches)
# scan_timeout = 0           # hard wall-clock cap per target for the scan stage in seconds
# delay = 0                  # milliseconds
# rate_limit = 0             # cap outbound requests/sec (0 = unlimited); also eases off under WAF thresholds
# retries = 0                # retry failed requests on HTTP 5xx / transient transport errors (0 = off; 429 always retried)
# retry_delay = 1000         # base delay (ms) for the exponential backoff between retries
# proxy = "http://127.0.0.1:8080"  # also used for remote provider fetches
# insecure = true            # skip TLS certificate verification (default true); set false to enforce validation
# follow_redirects = false
# ignore_return = [302, 403, 404]  # ignore responses carrying these HTTP status codes

# ENGINE
# workers = 50
# max_concurrent_targets = 50
# max_targets_per_host = 100

# XSS SCANNING
# encoders = ["url", "html"]  # none, url, 2url, 3url, 4url, html, htmlpad, base64, unicode, zwsp
# remote_payloads = ["payloadbox", "portswigger"]
# custom_blind_xss_payload = "blind.txt"
# blind_callback_url = "https://your-bxss-callback.com"
# blind_oob = ["oast.fun", "oast.me"]   # OOB/OAST via interactsh; [] = default public servers
# blind_oob_secret = "token"            # auth token for a self-hosted interactsh server
# blind_oob_wait = 30                   # seconds to keep polling for callbacks after the scan
# custom_payload = "payloads.txt"
# only_custom_payload = false
# custom_alert_value = "1"    # value used inside alert()/prompt()/confirm() in generated payloads
# custom_alert_type = "none"  # alert value handling: none (keep original), str (wrap value in quotes)
# inject_marker = "FUZZ"      # replace this marker in URL/headers/body with payloads instead of auto-injecting
# skip_xss_scanning = false
# max_payloads_per_param = 0  # cap payloads per param (0 = built-in safety cap of 3000 per set, unless deep_scan)
# deep_scan = false
# sxss = false
# sxss_url = ["https://target/echo"]  # one URL, or a list of pages to check
# sxss_method = "GET"
# sxss_retries = 3
# skip_ast_analysis = false
# analyze_external_js = false
# detect_outdated_libs = false

# HPP
# hpp = false                 # test HTTP Parameter Pollution

# WAF
# waf_bypass = "auto"         # auto, force, off
# skip_waf_probe = false
# force_waf = "cloudflare"    # treat the target as this WAF (replaces the detection result)
# waf_evasion = false
# waf_min_confidence = 0.3    # 0.0..=1.0 floor for WAF fingerprint confidence
"#;

// The JSON template (rarely used because TOML is preferred).
pub const DEFAULT_JSON_TEMPLATE: &str = "{\n  \"scan\": {}\n}";

#[cfg(test)]
mod tests;
