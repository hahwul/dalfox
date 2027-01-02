//! per-parameter job planning + HTTP-scannability.
//!
//! Extracted from the scanning hub; see `mod.rs` for the pipeline overview.

use super::*;
use crate::encoding::Selection;
use crate::parameter_analysis::InjectionContext;

/// What the payloads of a parameter normally cost. The scan stops at the first finding, or as
/// soon as one payload of every kind is known to be harmless: 15 to 55 requests on pages that
/// escape, filter or sit behind a WAF.
const LIKELY_PARAM_REQUESTS: usize = 50;

/// Requests for payloads, without those of the discovery.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub(crate) struct RequestEstimate {
    pub(crate) likely: usize,
    /// If nothing lets the scan stop before the end of its lists.
    pub(crate) most: usize,
}

impl RequestEstimate {
    pub(crate) fn add(&mut self, other: Self) {
        self.likely = self.likely.saturating_add(other.likely);
        self.most = self.most.saturating_add(other.most);
    }
}

/// The estimate for `param`. `args` and `cap` are those of the scan to come: REST, MCP and the
/// CLI all ask here, so that they say the same of a target.
pub(crate) fn estimate_requests(
    param: &Param,
    args: &EngineOptions,
    encoders: &[String],
    cap: usize,
) -> RequestEstimate {
    // Fragments never leave the client.
    if !param_is_http_scannable(param) {
        return RequestEstimate::default();
    }
    let enc_factor = crate::encoding::encoder_expansion_factor(encoders);
    let apply_cap = |n: usize| if cap == 0 { n } else { n.min(cap) };
    let most = estimate_param_requests(param, args, enc_factor, &apply_cap);
    // Custom payloads among those of Dalfox do not keep a scan from ending early.
    let sends_all = args.deep_scan || args.only_custom_payload;
    let likely = if sends_all {
        most
    } else {
        most.min(LIKELY_PARAM_REQUESTS)
    };
    RequestEstimate { likely, most }
}

/// The requests for the whole payload list of one parameter, mirroring `run_scanning`'s own
/// fan-out: it builds a reflection payload set and a DOM payload set, truncates
/// **each** to the effective per-parameter cap, and then sends one request per
/// payload in both (`total_tasks += reflection.len() + dom.len()`).
///
/// Not exact: wire-identical repeats (`dedup_wire_identical`) and DOM payloads whose response
/// the reflection phase already had are not subtracted, and WAF mutation/encoder expansion and
/// the shared CSP/tech payloads appended after the cap are not added.
pub(super) fn estimate_param_requests(
    p: &Param,
    scan_args: &EngineOptions,
    enc_factor: usize,
    apply_cap: &dyn Fn(usize) -> usize,
) -> usize {
    if sample_is_enough(p, scan_args) {
        return PLAIN_VALUE_SAMPLE;
    }
    let refl_len = if let Some(ctx) = &p.injection_context {
        crate::scanning::xss_common::get_dynamic_payloads(ctx, scan_args, &Selection::all())
            .unwrap_or_else(|_| vec![])
            .len()
    } else {
        let html_len = crate::payload::get_dynamic_xss_html_payloads().len() * enc_factor;
        let js_len = crate::payload::XSS_JAVASCRIPT_PAYLOADS.len() * enc_factor;
        html_len + js_len
    };
    // The exact set `generate_param_jobs` builds (JS-context breakouts, adaptive
    // variants, the JSONP verifiers every context gets), so the estimate cannot
    // drift from it. Pure — safe to call from the estimator.
    let dom_len = get_dom_payloads(p, scan_args, &Selection::all()).map_or(0, |v| v.len());
    apply_cap(refl_len).saturating_add(apply_cap(dom_len))
}
/// Payloads sent to a parameter that takes letters and digits only
/// ([`Param::plain_only`]), to see that none of them leaves a trace.
pub(crate) const PLAIN_VALUE_SAMPLE: usize = 15;

/// Whether [`PLAIN_VALUE_SAMPLE`] payloads are enough for `param`, as long as none
/// of them comes back. Not for payloads the user asked for, and not for a stored
/// value: the page that was probed is not the one that shows it.
pub(crate) fn sample_is_enough(param: &Param, args: &EngineOptions) -> bool {
    param.plain_only
        && !args.deep_scan
        && !args.sxss
        && !args.only_custom_payload
        && args.custom_payload.is_none()
}

/// Whether payloads that the page of the probe has no use for are left out of the
/// lists of `param`: not those the user asked for, not where the value is shown on
/// other pages, and not where it runs without getting out of its place.
fn useless_is_left_out(param: &Param, args: &EngineOptions) -> bool {
    !args.deep_scan
        && !args.sxss
        && !args.only_custom_payload
        && args.custom_payload.is_none()
        && param.framework_sink.is_none()
        && !param.in_js_exec_sink
}

/// Without any of these a payload stays in the string and the attribute that it is put into.
const ENDS_STRING: [char; 3] = ['\'', '"', '\\'];

/// Whether `payload` has a sign that may lead out of a string and that the page shows, or one
/// that is encoded. Where the page takes the quotes out of `'-alert(1)-'`, its own stand there.
pub(super) fn may_end_string(param: &Param, payload: &str) -> bool {
    let refused = param.invalid_specials.as_deref().unwrap_or_default();
    let is_encoded = |form: String| form != payload;
    payload.contains(|sign| ENDS_STRING.contains(&sign) && !refused.contains(&sign))
        || is_encoded(crate::scanning::check_reflection::decode_html_entities(
            payload,
        ))
        || urlencoding::decode(payload).is_ok_and(|text| is_encoded(text.into_owned()))
}

/// Leave out all but the first few of the `payloads` that stay in a string of code. What they
/// do there is up to the function that gets the string, and hangs on what they are, an address
/// or markup, not on how that is spelled.
pub(super) fn keep_few_that_stay(payloads: &mut Vec<String>) {
    /// Of each kind.
    const KEPT: usize = 6;
    let (mut addresses, mut others) = (0, 0);
    payloads.retain(|payload| {
        let decoded = crate::scanning::check_reflection::decode_html_entities(payload);
        let text: String = decoded
            .chars()
            .filter(|c| !c.is_whitespace() && !c.is_control())
            .collect();
        let text = urlencoding::decode(&text).map_or(text.clone(), |text| text.into_owned());
        let is_address = text
            .split_once(':')
            .is_some_and(|(scheme, _)| scheme.chars().all(|c| c.is_ascii_alphabetic()));
        let count = match text.contains(ENDS_STRING) {
            _ if is_address => &mut addresses,
            true => return true,
            false => &mut others,
        };
        *count += 1;
        *count <= KEPT
    });
}

/// Whether the HTTP scan phase will actually test `param`.
///
/// URL fragments are client-side only — HTTP servers never see them — so
/// `generate_param_jobs` spawns no worker for `Location::Fragment` params (the
/// AST DOM analyzer detects `location.hash` sources from response JS
/// independently, so coverage isn't lost). Async front-ends use this so their
/// `params_total` matches the number of per-parameter workers actually run
/// (keeping `estimated_completion_pct` honest) and so preflight estimates don't
/// bill requests for params that send none.
pub(crate) fn param_is_http_scannable(param: &crate::parameter_analysis::Param) -> bool {
    !matches!(
        param.location,
        crate::parameter_analysis::Location::Fragment
    )
}
/// Count of a target's parameters the HTTP scan phase will actually test.
pub(crate) fn http_scannable_param_count(target: &Target) -> usize {
    target
        .reflection_params
        .iter()
        .filter(|p| param_is_http_scannable(p))
        .count()
}
/// Drop every payload that puts the same request on the wire as an earlier one,
/// keeping the first (issue #1661), and stop once `limit` distinct requests are
/// kept (`0` = no limit). Returns the kept payloads and how many input payloads
/// were left unexamined past the limit.
///
/// For a query parameter a payload and its `url` encoding are one request: the
/// injector percent-encodes raw bytes with the same table `url_encode` uses and
/// passes existing `%XX` through, so with the default `url,html` encoders every
/// query payload used to be sent twice. The key is the encoded value the
/// injector writes into the URL (the rest of the URL is fixed per parameter),
/// so only exact wire repeats collapse. Other locations only drop exact
/// repeats of the same payload: their builders escape `%` (form bodies, JSON,
/// path segments), so an encoder variant there is a different request and
/// survives.
///
/// The original precedes its encoder variants in every catalog, so the raw form
/// is normally the one kept — the form the response analysis is written
/// against. The exception is a param whose probe found `<`/`>` blocked: the
/// angle prune drops the raw form but keeps its `%3C` twin, and that twin was
/// how the request reached the wire before this dedup existed. The group's
/// first slot then takes the twin's string, so the same request is still sent
/// and analysed as it was.
///
/// The limit is the per-parameter payload cap: everything past it would be
/// truncated anyway, and the unknown-context catalogs run to tens of thousands
/// of payloads, so walking them whole cost more CPU than the scan of a typical
/// reflecting parameter.
pub(crate) fn dedup_wire_identical(
    payloads: Vec<String>,
    param: &Param,
    limit: usize,
) -> (Vec<String>, usize) {
    let is_query = param.location == crate::parameter_analysis::Location::Query;
    let invalid = param.invalid_specials.as_deref().unwrap_or_default();
    let total = payloads.len();
    let room = if limit == 0 { total } else { limit.min(total) };
    let mut slot_of: HashMap<String, usize> = HashMap::with_capacity(room);
    let mut out: Vec<String> = Vec::with_capacity(room);
    // Most params carry no pre-encoding; skip its per-payload copy then.
    let plain = param
        .pre_encoding_pipeline
        .as_ref()
        .is_none_or(|pipeline| pipeline.is_empty())
        && param.pre_encoding.is_none();
    for (idx, p) in payloads.into_iter().enumerate() {
        // Off the query string the payload itself is the key: pre-encoding is
        // deterministic, and for XML/GraphQL bodies it rebuilds the whole
        // document, which would make every key a full request body.
        let key = match (is_query, plain) {
            (true, true) => crate::scanning::url_inject::query_wire_value(&p),
            (true, false) => crate::scanning::url_inject::query_wire_value(
                &crate::encoding::pre_encoding::apply_param_encoding(&p, param),
            ),
            (false, _) => p.clone(),
        };
        match slot_of.get(&key) {
            Some(&slot) => {
                if raw_angle_pruned(&out[slot], invalid) && !raw_angle_pruned(&p, invalid) {
                    out[slot] = p;
                }
            }
            None if limit > 0 && out.len() == limit => return (out, total - idx),
            None => {
                slot_of.insert(key, out.len());
                out.push(p);
            }
        }
    }
    (out, 0)
}

/// One payload of a finished list. The same text sits in the lists of every
/// parameter with the same [`payload_shape`], so the lists share it. Not
/// `Arc<str>`: that copies every text again when a list is finished.
pub(crate) type Payload = Arc<String>;

/// A finished payload list, shared by the parameters that get the same one.
#[derive(Clone)]
pub(crate) struct PayloadList(Arc<[Payload]>);

impl PayloadList {
    /// The list for one phase to reorder, extend and drop. Copies pointers, no
    /// text.
    pub(crate) fn into_vec(self) -> Vec<Payload> {
        self.0.to_vec()
    }

    /// Drop the others. The answer is how many these were.
    pub(super) fn retain(&mut self, is_kept: impl Fn(&str) -> bool) -> usize {
        let kept = self.0.iter().filter(|payload| is_kept(payload));
        let kept: Arc<[Payload]> = kept.cloned().collect();
        let dropped = self.0.len() - kept.len();
        self.0 = kept;
        dropped
    }
}

impl std::ops::Deref for PayloadList {
    type Target = [Payload];
    fn deref(&self) -> &[Payload] {
        &self.0
    }
}

impl From<Vec<String>> for PayloadList {
    fn from(payloads: Vec<String>) -> Self {
        Self(payloads.into_iter().map(Payload::new).collect())
    }
}

/// `param` with only the fields its payload lists depend on. The generators are
/// handed this instead of the parameter, so equal shapes cannot give different
/// lists: a field that is not copied here is one they cannot see.
fn payload_shape(param: &Param) -> Param {
    // Read as sets by every generator; the per-character probe fills them in
    // the order its responses arrive.
    let sorted = |specials: &Option<Vec<char>>| {
        let mut specials = specials.clone();
        if let Some(chars) = &mut specials {
            chars.sort_unstable();
        }
        specials
    };
    let mut shape = Param {
        injection_context: param.injection_context.clone(),
        valid_specials: sorted(&param.valid_specials),
        invalid_specials: sorted(&param.invalid_specials),
        escaped_specials: sorted(&param.escaped_specials),
        js_breakout: param.js_breakout.clone(),
        in_js_exec_sink: param.in_js_exec_sink,
        case_folded: param.case_folded,
        length_limited: param.length_limited,
        length_limit: param.length_limit,
        ways_out: param.ways_out,
        in_code_string: param.in_code_string && param.sealed.copies > 0,
        keeps_fullwidth: param.keeps_fullwidth,
        allowed_tag: param.allowed_tag,
        inert_closer: param.inert_closer.clone(),
        observed_payloads: param.observed_payloads.clone(),
        in_cdata: param.in_cdata,
        framework_sink: param.framework_sink.clone(),
        xml_namespace_candidate: param.xml_namespace_candidate.clone(),
        ..Param::new(String::new(), String::new(), param.location.clone())
    };
    // Only `dedup_wire_identical` reads these, and only for a query parameter.
    // Elsewhere they can carry a whole request body.
    if param.location == crate::parameter_analysis::Location::Query {
        shape.pre_encoding = param.pre_encoding.clone();
        shape.pre_encoding_pipeline = param.pre_encoding_pipeline.clone();
    }
    shape
}

/// What [`PayloadLists::build`] makes for one [`payload_shape`].
struct BuiltLists {
    reflection: PayloadList,
    dom: PayloadList,
    /// Bypass variants made on the way, for `MutationStats`.
    variants: HashMap<crate::waf::bypass::MutationType, u64>,
}

/// Payload lists by [`payload_shape`], each built once.
///
/// The parameters of a target mostly share one or two shapes, and the lists of
/// one shape are megabytes that take milliseconds to build (ten times that with
/// WAF bypass on). One instance belongs to one combination of options, bypass
/// strategy and shared payloads: those are not part of the key.
#[derive(Default)]
pub(crate) struct PayloadLists(
    std::sync::Mutex<HashMap<String, Arc<std::sync::OnceLock<BuiltLists>>>>,
);

impl PayloadLists {
    /// The reflection and DOM lists of `param`. Counts the bypass variants in
    /// them toward `stats` for every parameter, built here or not.
    pub(crate) fn for_param(
        &self,
        param: &Param,
        args: &EngineOptions,
        waf_strategy: Option<&crate::waf::bypass::BypassStrategy>,
        shared_payloads: &[String],
        stats: Option<&crate::waf::bypass::MutationStats>,
    ) -> (PayloadList, PayloadList) {
        let shape = payload_shape(param);
        // `Param` is not `Hash`; its `Debug` form names every field. The map
        // lock is not held while building, only the slot of this shape is.
        let slot = self
            .0
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .entry(format!("{shape:?}"))
            .or_default()
            .clone();
        let mut reused = true;
        let built = slot.get_or_init(|| {
            reused = false;
            Self::build(&param.name, &shape, args, waf_strategy, shared_payloads)
        });
        if reused {
            crate::dbg_log!(
                "param {}: same payload lists as an earlier parameter",
                param.name
            );
        }
        if let Some(stats) = stats
            && let Ok(mut total) = stats.variants_generated.lock()
        {
            for (mutation, count) in &built.variants {
                *total.entry(*mutation).or_insert(0) += count;
            }
        }
        (built.reflection.clone(), built.dom.clone())
    }

    /// Build the lists of one shape by applying, in order: context-aware base
    /// generation, the `--max-payloads-per-param` cap, WAF bypass mutations +
    /// extra encoders, the adaptive angle prune/hoist, and the shared CSP/tech
    /// payloads. `name` is the parameter to log it under.
    fn build(
        name: &str,
        param: &Param,
        args: &EngineOptions,
        waf_strategy: Option<&crate::waf::bypass::BypassStrategy>,
        shared_payloads: &[String],
    ) -> BuiltLists {
        let stats = crate::waf::bypass::MutationStats::default();
        let xml_namespace_payloads = param
            .xml_namespace_candidate
            .as_deref()
            .map(|content_type| get_xml_namespace_payloads(param, content_type));
        let xml_namespace_probe_only =
            xml_namespace_payloads.is_some() && !args.deep_scan && !args.only_custom_payload;
        let cap = effective_payload_cap(args.max_payloads_per_param, args.deep_scan);
        let is_judged = !xml_namespace_probe_only && useless_is_left_out(param, args);
        let ways = param.ways_out.filter(|_| is_judged);
        let limit = param.length_limit.filter(|_| is_judged);
        let is_undecoded =
            |p: &str| is_judged && param.keeps_fullwidth && block_learner::is_fullwidth(p);
        let leads_out =
            |p: &str| ways.is_none_or(|ways| shape_proof::leads_out(p, ways)) && !is_undecoded(p);
        // A length limit drops most of what is made.
        let enough = if limit.is_some() { 0 } else { cap };
        let [for_reflection, for_dom] = [0, 1].map(|_| Selection::of(Some(&leads_out), enough));
        let mut reflection_payloads = if xml_namespace_probe_only {
            xml_namespace_payloads.clone().unwrap_or_default()
        } else if let Some(context) = &param.injection_context {
            crate::scanning::xss_common::get_dynamic_payloads(context, args, &for_reflection)
                .unwrap_or_else(|_| vec![])
        } else {
            get_fallback_reflection_payloads(args, &for_reflection).unwrap_or_else(|_| vec![])
        };
        let mut dom_payloads = if xml_namespace_probe_only {
            Vec::new()
        } else {
            get_dom_payloads(param, args, &for_dom).unwrap_or_else(|_| vec![])
        };
        if !xml_namespace_probe_only && let Some(xml_payloads) = &xml_namespace_payloads {
            reflection_payloads.splice(0..0, xml_payloads.clone());
            dom_payloads.splice(0..0, xml_payloads.clone());
        }

        // Issue #1075: prepend filter-constrained synthesized payloads to the
        // reflection set when active probing produced a character profile for
        // this parameter. (Non-JS DOM payloads receive synthesis separately
        // inside `get_dom_payloads` → `generate_adaptive_payloads`; JS-context
        // DOM payloads use the dedicated script-breakout set instead.) Placing
        // them first lets the first-hit-wins reflection loop try shapes built
        // for this exact filter before the broad catalog, lifting detection on
        // custom filters; under non-`--deep-scan` runs that ordering can also
        // cut requests by hitting earlier.
        //
        // Note: with an explicit small `--max-payloads-per-param` (< the synth
        // count), the truncation below can evict the catalog entirely in favour
        // of these higher-signal synthesized payloads — intentional, since the
        // user asked for few payloads and these are the ones most likely to fire.
        if !args.only_custom_payload
            && !xml_namespace_probe_only
            && let Some(context) = &param.injection_context
            && (param.invalid_specials.is_some() || param.valid_specials.is_some())
        {
            let invalid = param.invalid_specials.as_deref().unwrap_or_default();
            let valid = param.valid_specials.as_deref().unwrap_or_default();
            // #1072: escaped-quote signal (JS string contexts) drives synthesis
            // to emit backslash-prefixed breakouts that survive server escaping.
            let escaped = param.escaped_specials.as_deref().unwrap_or_default();
            // #1073 follow-up: the breakout computed from this site's observed
            // inline-<script> prefix, emitted ahead of the fixed catalog.
            let observed_breakout = param.js_breakout.as_deref();
            let mut synthesized = crate::payload::synthesis::synthesize_payloads(
                context,
                invalid,
                valid,
                escaped,
                observed_breakout,
            );
            synthesized.retain(|p| leads_out(p));
            if !synthesized.is_empty() {
                let mut seen: std::collections::HashSet<String> =
                    std::collections::HashSet::with_capacity(
                        synthesized.len() + reflection_payloads.len(),
                    );
                let mut merged = Vec::with_capacity(synthesized.len() + reflection_payloads.len());
                for p in synthesized.into_iter().chain(reflection_payloads) {
                    if seen.insert(p.clone()) {
                        merged.push(p);
                    }
                }
                reflection_payloads = merged;
            }
        }

        if !args.only_custom_payload
            && !xml_namespace_probe_only
            && let Some(context) = &param.injection_context
        {
            let mut constrained = crate::payload::synthesis::constrained_payloads(
                context,
                param.invalid_specials.as_deref().unwrap_or_default(),
                param.case_folded,
                param.length_limited,
            );
            constrained.retain(|p| leads_out(p));
            reflection_payloads.splice(0..0, constrained.iter().cloned());
            dom_payloads.splice(0..0, constrained);
        }

        if param.in_js_exec_sink && !args.only_custom_payload && !xml_namespace_probe_only {
            for p in ["confirm(1)", "alert(1)"] {
                reflection_payloads.retain(|x| x != p);
                reflection_payloads.insert(0, p.to_string());
            }
        }

        if let Some(limit) = limit {
            limit.retain(&mut reflection_payloads);
            limit.retain(&mut dom_payloads);
        }

        reflection_payloads.retain(|p| !is_undecoded(p));
        dom_payloads.retain(|p| !is_undecoded(p));
        if is_judged && param.in_code_string {
            keep_few_that_stay(&mut reflection_payloads);
            keep_few_that_stay(&mut dom_payloads);
        }

        // Cap the *base* reflection and DOM catalogs independently (each to
        // `cap`) BEFORE WAF-bypass expansion and the shared-payload append below.
        // An explicit --max-payloads-per-param wins; otherwise a built-in safety
        // cap bounds the request fan-out on parameters that reflect every payload
        // without DOM-verifying (self-link echoes — issue #1153), where the DOM
        // phase would otherwise send the full ~10k+ payload set. --deep-scan lifts
        // the built-in cap (truly unlimited).
        //
        // Capping the BASE catalog (not the post-expansion set) is deliberate:
        // `expand_waf_payloads` keeps the de-duplicated originals at the front and
        // appends every structural-mutation / extra-encoder variant at the tail,
        // so capping *after* expansion truncates 100% of the WAF-bypass variants
        // whenever the base alone exceeds the cap (e.g. ~9k attribute-context
        // payloads vs the 3000 default) — silently defeating WAF bypass on exactly
        // the params it was selected for. Capping first lets each surviving base
        // payload keep its full bypass expansion; with no WAF the set is unchanged
        // by expansion, so the self-link amplification is still bounded to `cap`.
        // Wire repeats are dropped before the cap so they cannot spend its slots.
        let mut refl_dropped;
        let mut dom_dropped;
        (reflection_payloads, refl_dropped) = dedup_wire_identical(reflection_payloads, param, cap);
        (dom_payloads, dom_dropped) = dedup_wire_identical(dom_payloads, param, cap);
        refl_dropped += for_reflection.left();
        dom_dropped += for_dom.left();
        // Surface the built-in cap (an explicit user cap is the operator's own
        // deliberate choice, not a silent one) so a trimmed run is never
        // silent — "No silent caps".
        if args.max_payloads_per_param == 0 && (refl_dropped > 0 || dom_dropped > 0) {
            crate::dbg_log!(
                "param {}: built-in payload safety cap {} left {} reflection + {} DOM base payload(s) unsent (wire repeats among them included); raise with --max-payloads-per-param or --deep-scan",
                name,
                cap,
                refl_dropped,
                dom_dropped
            );
        }

        // Apply WAF bypass expansion if a WAF was detected. The two bypass
        // axes are kept orthogonal rather than multiplied together (see
        // `expand_waf_payloads`): structural mutations are sent raw and
        // encoder variants are applied to the originals only, so we never
        // emit the low-yield `encode(mutate(p))` cross product. The tagged
        // mutation pass still feeds `record_variant`, which powers the
        // per-target effectiveness counter in
        // target_summary.waf.bypass.mutations_applied[].
        if let Some(strategy) = waf_strategy {
            reflection_payloads = expand_waf_payloads(&reflection_payloads, strategy, Some(&stats));
            dom_payloads = expand_waf_payloads(&dom_payloads, strategy, Some(&stats));
        }

        // Adaptive prune + reorder: when active probing recorded that the
        // server strips `<` / `>`, (a) drop reflection/DOM payloads whose
        // raw bytes carry those characters (guaranteed misses), and
        // (b) hoist payloads that carry no `<`/`>` in any encoded form to
        // the front of the list. The reorder is the bigger lever: the
        // loop's `reflection_found_locally` short-circuit means the first
        // reflecting payload zeros out the rest of the budget, so putting
        // angle-free payloads (event-handler / quote-breakout shapes that
        // actually work against an angle-stripping filter) before the
        // angle-encoded variants collapses the per-param request count
        // from thousands to dozens on attribute-context params.
        if let Some(invalid) = param.invalid_specials.as_deref()
            && !invalid.is_empty()
        {
            let refl_before = reflection_payloads.len();
            let dom_before = dom_payloads.len();
            reflection_payloads = prune_blocked_raw_angles(reflection_payloads, invalid);
            dom_payloads = prune_blocked_raw_angles(dom_payloads, invalid);
            reflection_payloads = hoist_angle_free_payloads(reflection_payloads, invalid);
            dom_payloads = hoist_angle_free_payloads(dom_payloads, invalid);
            if refl_before != reflection_payloads.len() || dom_before != dom_payloads.len() {
                crate::dbg_log!(
                    "adaptive prune (param={}): reflection {}→{}, dom {}→{} (invalid_specials={:?})",
                    name,
                    refl_before,
                    reflection_payloads.len(),
                    dom_before,
                    dom_payloads.len(),
                    invalid,
                );
            }
        }

        // These have a `<` although the prune above removes it: in the one tag the
        // filter leaves, or where a framework undoes the escaping.
        let mut for_this_place = Vec::new();
        if !args.only_custom_payload {
            let mut first = param.observed_payloads.clone();
            if let Some(tag) = param.allowed_tag {
                let closer = param.inert_closer.as_deref();
                let closer = closer.unwrap_or_else(|| super::comment_end(param));
                first.extend(crate::payload::synthesis::allowed_tag_payloads(tag, closer));
            }
            if param.framework_sink.is_some() {
                first.push(crate::payload::synthesis::inner_html_payload());
            }
            let blocked = |c: &char| {
                param
                    .invalid_specials
                    .as_ref()
                    .is_some_and(|i| i.contains(c))
            };
            if !blocked(&'<')
                && !blocked(&'>')
                && !xml_namespace_probe_only
                && let Some(end) = crate::payload::synthesis::context_closer(
                    param.injection_context.as_ref(),
                    |c| blocked(&c),
                )
            {
                let end = format!("{end}{}", param.inert_closer.as_deref().unwrap_or_default());
                // Only these run where the policy blocks inline script. A value
                // in a script the page runs anyway needs none.
                if !matches!(
                    param.injection_context,
                    Some(InjectionContext::Javascript(_))
                ) {
                    first.extend(
                        shared_payloads
                            .iter()
                            .filter(|p| crate::payload::xss_csp_bypass::loads_allowed_script(p))
                            .map(|p| format!("{end}{p}")),
                    );
                }
                if param.inert_closer.is_some() {
                    first.extend(crate::payload::synthesis::inert_closer_payloads(&end));
                }
            }
            // Script code there needs no `]]>`.
            if param.in_cdata
                && xml_namespace_payloads.is_none()
                && !blocked(&'<')
                && !blocked(&'>')
                && !matches!(
                    param.injection_context,
                    Some(InjectionContext::Javascript(_) | InjectionContext::Css(_))
                )
            {
                first.extend(cdata_payloads());
            }
            reflection_payloads.splice(0..0, first.iter().cloned());
            dom_payloads.splice(0..0, first.iter().cloned());
            for_this_place = first;
        }

        // Append shared payloads (CSP bypass + tech-specific) AFTER the cap so
        // the safety cap can never trim these few, high-value payloads. They
        // still get the same WAF-bypass expansion as the base set.
        if !args.only_custom_payload && !xml_namespace_probe_only && !shared_payloads.is_empty() {
            let mut shared_refl: Vec<String> = shared_payloads.to_vec();
            let mut shared_dom: Vec<String> = shared_payloads.to_vec();
            if let Some(strategy) = waf_strategy {
                shared_refl = expand_waf_payloads(&shared_refl, strategy, Some(&stats));
                shared_dom = expand_waf_payloads(&shared_dom, strategy, Some(&stats));
            }
            // Apply the same adaptive prune the base set got: when the server
            // strips `<`/`>`, angle-bearing shared payloads (many CSP-bypass
            // shapes) are guaranteed misses, so drop them rather than spend a
            // request each. Preserves the pre-cap-reorder behavior for shared.
            if let Some(invalid) = param.invalid_specials.as_deref()
                && !invalid.is_empty()
            {
                shared_refl = prune_blocked_raw_angles(shared_refl, invalid);
                shared_dom = prune_blocked_raw_angles(shared_dom, invalid);
            }
            reflection_payloads.extend(shared_refl);
            dom_payloads.extend(shared_dom);
        }

        // Apply custom alert value substitution (--custom-alert-value / --custom-alert-type)
        // across all finalized reflection and DOM payloads.
        reflection_payloads =
            crate::scanning::xss_common::apply_custom_alert_substitution(reflection_payloads, args);
        dom_payloads =
            crate::scanning::xss_common::apply_custom_alert_substitution(dom_payloads, args);
        // Again when WAF expansion or the shared append ran: both add encoder
        // variants that can repeat a request already in the set. Skipped
        // otherwise — the pass costs milliseconds per parameter.
        if waf_strategy.is_some() || !shared_payloads.is_empty() {
            reflection_payloads = dedup_wire_identical(reflection_payloads, param, 0).0;
            dom_payloads = dedup_wire_identical(dom_payloads, param, 0).0;
            if is_judged {
                let is_of_use = |p: &String| leads_out(p) || for_this_place.contains(p);
                reflection_payloads.retain(is_of_use);
                dom_payloads.retain(is_of_use);
            }
        }
        if let Some(limit) = limit {
            limit.retain(&mut reflection_payloads);
            limit.retain(&mut dom_payloads);
        }
        if param.location == crate::parameter_analysis::Location::Header {
            // No request can carry these.
            let fits = |p: &String| reqwest::header::HeaderValue::from_str(p).is_ok();
            reflection_payloads.retain(fits);
            dom_payloads.retain(fits);
        }

        BuiltLists {
            reflection: reflection_payloads.into(),
            dom: dom_payloads.into(),
            variants: stats.snapshot().variants,
        }
    }
}

/// === Stage 4: Payload Generation — build per-parameter payload sets ===
///
/// One [`ParamPayloadJob`] of `(param, reflection payloads, DOM payloads)` per
/// (non-fragment) reflection parameter, see [`PayloadLists`]. Returns the jobs
/// plus the total payload count used to size the progress bar (one tick per
/// reflection + DOM payload).
pub(crate) fn generate_param_jobs(
    target: &Target,
    args: &EngineOptions,
    waf_strategy: Option<&crate::waf::bypass::BypassStrategy>,
    shared_payloads: &[String],
) -> (Vec<ParamPayloadJob>, u64) {
    let lists = PayloadLists::default();
    let stats = target.mutation_stats.as_deref();
    let mut total_tasks = 0u64;
    let mut param_jobs: Vec<ParamPayloadJob> = Vec::with_capacity(target.reflection_params.len());
    for param in &target.reflection_params {
        // URL fragments are client-side only — HTTP servers never see them, so
        // reflection probes for `Location::Fragment` params would be pure-waste
        // requests. See `param_is_http_scannable`.
        if !param_is_http_scannable(param) {
            continue;
        }
        let (reflection_payloads, dom_payloads) =
            lists.for_param(param, args, waf_strategy, shared_payloads, stats);
        // One pb.inc(1) per reflection payload plus one per DOM payload.
        // The previous `len * (1 + len)` formula overcounted by orders of
        // magnitude, which made `{eta}` meaningless (it would project hours
        // for a sub-minute scan).
        total_tasks += reflection_payloads.len() as u64 + dom_payloads.len() as u64;
        param_jobs.push((param.clone(), reflection_payloads, dom_payloads));
    }
    (param_jobs, total_tasks)
}
