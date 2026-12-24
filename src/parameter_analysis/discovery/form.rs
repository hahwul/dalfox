//! Discovery surface: form. See the module docs in `mod.rs`.

use super::*;
use crate::parameter_analysis::fetch_injection;
use crate::parameter_analysis::form_context::{FormContext, is_token_field};
use std::collections::{HashMap, HashSet};

/// Discover POST form parameters by parsing HTML forms from the GET response,
/// under the scan's `args`, which can keep form fields whose submission did
/// not echo the probe marker.
///
/// That happens under `--sxss`. Every probe here keeps a field only
/// when the marker comes back in the *immediate* response, which a stored sink
/// by definition fails: a comment form's write endpoint answers "saved" and
/// the value surfaces later, on the page that lists comments. Dropping those
/// fields left the scan with nothing to test, so `--sxss` against the canonical
/// form-backed stored sink reported clean without ever requesting the
/// retrieval URL. Kept fields carry `form_action_url` / `form_origin_url`, which
/// is what the stored-XSS stages resolve their check URLs from, and the
/// Stage-0 probe still drops any field whose value is never stored.
pub(crate) async fn check_form_discovery_with(
    target: &Target,
    args: &EngineOptions,
    reflection_params: Arc<Mutex<Vec<Param>>>,
    semaphore: Arc<Semaphore>,
) {
    let keep_unreflected = args.sxss;
    // Only discover forms when the target doesn't already have POST data
    if target.data.is_some() || target.method.eq_ignore_ascii_case("POST") {
        return;
    }

    let client = target.build_client_or_default();
    let test_value = crate::scanning::markers::bracketed_marker();

    // Fetch the page via GET to find forms. With no body (checked above) and a
    // GET target, that is exactly the base request, so it is shared with the
    // miners that follow.
    let shared;
    let fetched;
    let mut visitor = None;
    let html: &str = if target.parse_method() == reqwest::Method::GET {
        let Some(base) = crate::parameter_analysis::base_response(target).await else {
            return;
        };
        shared = base;
        visitor = shared.visitor.as_ref();
        &shared.body
    } else {
        let request = crate::utils::build_request(
            &client,
            target,
            reqwest::Method::GET,
            target.url.clone(),
            None,
        );
        let Some(text) = crate::parameter_analysis::fetch_text(target, request).await else {
            return;
        };
        fetched = text;
        &fetched
    };

    /// Most fields probed per discovered form. See the truncation site below:
    /// the probing cost is quadratic in the field count, so this bounds what a
    /// single hostile (or generated) page can make a scan spend.
    const MAX_FORM_FIELDS: usize = 200;

    /// Most distinct forms probed per page, and most distinct inline-JSON /
    /// `JSON.stringify` key sets. Each costs a probe per field, and nothing
    /// else bounded how many a page could declare: a page of 400 000 tiny
    /// forms was 800 000 discovery requests. Forms alike (a product grid's
    /// add-to-cart forms, see [`SeenForms`]) are folded first, so the cap only
    /// bites on genuinely distinct ones.
    const MAX_DISTINCT_FORMS: usize = 100;

    // Fully-owned form descriptor extracted from the HTML. Keeping these as
    // Send-safe `String` / `Url` lets the scraper document get dropped before
    // the async probing loop below, which is a prerequisite for ever moving
    // this function off the current_thread runtime.
    struct FormInfo {
        url: url::Url,
        location: Location,
        controls: Vec<Control>,
    }

    // Parse forms in a tight scope so `scraper::Html` (which is !Send) never
    // escapes. Collect into `Vec<FormInfo>` before touching any await.
    let forms: Vec<FormInfo> = {
        let document = crate::utils::html::parse_document_bounded(html);
        let form_sel = selectors::form();

        let mut out = Vec::new();
        let mut seen_forms = SeenForms::default();
        for form in document.select(form_sel) {
            if out.len() >= MAX_DISTINCT_FORMS {
                crate::dbg_log!(
                    "page declares more than {} distinct forms; probing the first {}",
                    MAX_DISTINCT_FORMS,
                    MAX_DISTINCT_FORMS
                );
                break;
            }
            let form_method = form.value().attr("method").unwrap_or("get");
            let is_post = form_method.eq_ignore_ascii_case("post");
            let enctype = form.value().attr("enctype").unwrap_or("");
            let is_multipart = enctype.eq_ignore_ascii_case("multipart/form-data");

            // Only probe forms whose action the scan is allowed to send the
            // operator's credentials to; see the resolver for what that means
            // and why the action attribute cannot be trusted.
            let action = form.value().attr("action").unwrap_or("");
            let Some(form_url) =
                crate::utils::http::resolve_probeable_form_action(&target.url, action)
                    .filter(|u| args.url_in_scope(u.as_str()))
            else {
                continue;
            };

            let controls = controls_of(form);
            if controls.is_empty() || logs_out(&form_url, form) {
                continue;
            }
            // Cap the field list. Probing a form is O(fields²) in work *and* in
            // bytes: each field gets its own request, and each of those
            // requests rebuilds the entire multipart body. A page serving a
            // form with 50 000 inputs therefore costs 50 000 requests carrying
            // ~2.5e9 field copies between them. `MAX_DISCOVERED_PARAMS` bounds
            // the params a scan carries on every interface, but only *after*
            // discovery has already paid for them.
            //
            // Note what is capped: the number of fields *probed*, not the field
            // list itself. Truncating the list looked equivalent but was not —
            // the same list builds the submitted body, so a >200-field form
            // would be probed with an incomplete body. Servers reject a form
            // submission missing its required fields, so those probes come back
            // non-reflecting and the form can lose discovery of *every* one of
            // its parameters, not just the ones past the cap.
            if controls.len() > MAX_FORM_FIELDS {
                crate::dbg_log!(
                    "form at {} has {} fields; probing the first {} (all are still submitted)",
                    form_url,
                    controls.len(),
                    MAX_FORM_FIELDS
                );
            }

            let names: Vec<&str> = controls.iter().map(|c| &*c.name).collect();
            let shape = format!("{form_url} {is_post} {is_multipart} {names:?}");
            let hidden = controls.iter().filter(|c| c.hidden && !c.token);
            if !seen_forms.is_new(shape, hidden.map(|c| (&*c.name, &*c.value))) {
                continue;
            }

            out.push(FormInfo {
                url: form_url,
                location: match (is_post, is_multipart) {
                    (true, true) => Location::MultipartBody,
                    (true, false) => Location::Body,
                    (false, _) => Location::Query,
                },
                controls,
            });
        }
        out
    };

    let mut batch: Vec<Param> = Vec::new();

    let mut typed_probes = 0;
    for FormInfo {
        url: form_url,
        location,
        controls,
    } in forms
    {
        let found_before = batch.len();
        // Whether it is known if a token outlives the submission it was used in.
        let mut knows_token = false;
        let has_password = controls.iter().any(|c| c.kind == ControlKind::Password);
        // A stored value is asked for by name (`--sxss`), and the handler that
        // stores it wants the other fields too.
        let mut fields = submitted_fields(&controls, keep_unreflected);
        // A form too large to be sent whole has no use for a token either.
        let form = (location != Location::Query && fields.is_some()).then(|| {
            let form = FormContext::discovered(
                target,
                form_url.clone(),
                controls
                    .iter()
                    .map(|c| (c.name.clone(), c.value.clone(), c.token)),
                crate::parameter_analysis::is_stateful(target, args),
            );
            // The session of the base page is good for one form. In the next
            // one's answers it would show what the probes stored through this one.
            if let Some(visitor) = visitor.take() {
                form.join_session(visitor);
            }
            Arc::new(form)
        });
        // Built and sent like every later request for the parameter, so that
        // what discovery finds is also what the scan reaches.
        let param_of = |control: &Control, fields: &Option<Arc<str>>| Param {
            form_action_url: Some(form_url.to_string()),
            form_origin_url: Some(target.url.to_string()),
            form_fields: fields.clone(),
            form: form.clone().filter(|_| fields.is_some()),
            free_text: control.kind == ControlKind::Text && control.sample.is_none(),
            ..Param::new(
                control.name.clone(),
                control.value.clone(),
                location.clone(),
            )
        };
        let fill_required = keep_unreflected || !has_password;
        let mut only_in_fields = true;
        for filled in [false, true] {
            if filled {
                // Nothing came back, or only in the form that is shown once more:
                // the handler may want every field. One request tells, except where
                // it could open an account.
                let sent = || controls.iter().filter(|c| c.kind != ControlKind::Unsent);
                let all: Vec<_> = sent()
                    .map(|c| match (&c.kind, c.typed_value()) {
                        (ControlKind::Text, None) => (c.name.as_str(), test_value),
                        (_, typed) => (c.name.as_str(), typed.unwrap_or(&c.value)),
                    })
                    .collect();
                // With a single empty field this is the request just made.
                let empty = controls
                    .iter()
                    .filter(|c| c.filled_value() != c.value && !c.required)
                    .count();
                let same = empty < 2 && !controls.iter().any(|c| c.unticked && !c.required);
                if !only_in_fields || has_password || keep_unreflected || same {
                    break;
                }
                // One field once more, with the value it has among all. Not the
                // token, which would go out as the page had it.
                let Some((first, &(_, value))) = sent().zip(&all).find(|(c, _)| !c.token) else {
                    break;
                };
                let all_fields = shared_fields(encode_pairs(all.iter().copied()));
                let probe = param_of(first, &all_fields);
                let _permit = semaphore.acquire().await.expect("acquire semaphore permit");
                let text = Box::pin(fetch_injection(&client, target, &probe, value)).await;
                if target.delay > 0 {
                    sleep(Duration::from_millis(target.delay)).await;
                }
                // What came back for the incomplete form is tested as well: the page
                // with the complaint is another one.
                let has_more = |text: &str| match batch.len() > found_before {
                    true => !has_markers_in_fields_only(text),
                    false => crate::scanning::markers::probe_reflected(text),
                };
                if !text.is_some_and(|text| has_more(&text)) {
                    break;
                }
                fields = submitted_fields(&controls, true);
            }
            for control in controls.iter().take(MAX_FORM_FIELDS) {
                let _permit = semaphore.acquire().await.expect("acquire semaphore permit");
                let mut param = param_of(control, &fields);
                let text = Box::pin(fetch_injection(&client, target, &param, test_value)).await;
                if !knows_token
                    && let Some(form) = param
                        .form
                        .clone()
                        .filter(|f| f.has_token_beside(&param.name))
                    && let Some(text) = &text
                    && crate::scanning::markers::probe_reflected(text)
                {
                    let lasts = Box::pin(form.token_lasts(&client, target)).await;
                    // With the value still in its field, this may be the complaint
                    // about it, and the token unspent. That says nothing about the
                    // other parameters.
                    let refused = lasts && markers_in_fields(text, Some(&param.name)) > 0;
                    knows_token = !refused;
                    if refused {
                        param.form = Some(form.in_new_session(target));
                    }
                    if let Some(form) = param.form.as_ref().filter(|_| lasts) {
                        form.reuse_token();
                    }
                }
                only_in_fields =
                    only_in_fields && text.as_deref().is_none_or(has_markers_in_fields_only);
                batch.extend(form_field_param(text, keep_unreflected, param));
                if target.delay > 0 {
                    sleep(Duration::from_millis(target.delay)).await;
                }
            }
        }

        // A field that did not come back may only take what its type says.
        for control in controls.iter().take(MAX_FORM_FIELDS) {
            let Some(value) = control.typed_value() else {
                continue;
            };
            if batch[found_before..].iter().any(|p| p.name == control.name)
                || typed_probes >= MAX_TYPED_PROBES
            {
                continue;
            }
            typed_probes += 1;
            let param = Param {
                value: value.to_string(),
                ..param_of(control, &fields)
            };
            let found =
                crate::parameter_analysis::kept_value::find_wrapping(target, param, &semaphore)
                    .await;
            if let Some(Param {
                form: Some(form), ..
            }) = &found
            {
                form.record_answer(target, &control.name, 200, "");
            }
            batch.extend(found);
        }

        // Also try JSON body if the form has a single text-like field
        if controls.len() <= 3 {
            let _permit = semaphore.acquire().await.expect("acquire semaphore permit");
            let json = |value: &dyn Fn(&Control) -> &str| {
                let map: serde_json::Map<_, _> = controls
                    .iter()
                    .map(|c| (c.name.clone(), value(c).into()))
                    .collect();
                serde_json::Value::Object(map).to_string()
            };
            let param_of = |control: &Control, fields: String| Param {
                location: Location::JsonBody,
                ..param_of(control, &shared_fields(fields))
            };
            // The marker is in every field. Not in the token, which is filled in.
            let first = controls.iter().find(|c| !c.token).unwrap_or(&controls[0]);
            let probe = param_of(first, json(&|_| test_value));
            if let Some(text) = fetch_injection(&client, target, &probe, test_value).await
                && crate::scanning::markers::probe_reflected(&text)
            {
                let analysis = ReflectionAnalysis::of(&text);
                for control in &controls {
                    batch.push(
                        param_of(control, json(&|c| c.value_to_send(fill_required)))
                            .with_analysis(&analysis),
                    );
                }
            }
        }
    }

    // Detect inline JSON object hints in page body (e.g., {"name":"value"} in text or code).
    // This catches cases where the page documents a JSON API without using JSON.stringify.
    {
        static JSON_INLINE_RE: OnceLock<regex::Regex> = OnceLock::new();
        let inline_re = JSON_INLINE_RE.get_or_init(|| {
            regex::Regex::new(r#"\{["\s]*"(\w+)"["\s]*:["\s]*"[^"]*"[^}]*\}"#)
                .expect("inline JSON regex is valid")
        });
        let mut seen_key_sets: HashSet<Vec<String>> = HashSet::new();
        for caps in inline_re.captures_iter(html) {
            if seen_key_sets.len() >= MAX_DISTINCT_FORMS {
                break;
            }
            let full = caps.get(0).map_or("", |m| m.as_str());
            // Try to parse as JSON
            if let Ok(serde_json::Value::Object(obj)) =
                serde_json::from_str::<serde_json::Value>(full)
            {
                let keys: Vec<String> = obj.keys().cloned().collect();
                if keys.is_empty() {
                    continue;
                }
                // Skip if all keys are already known
                let all_known = {
                    let guard = reflection_params.lock().await;
                    keys.iter().all(|k| {
                        guard
                            .iter()
                            .any(|p| p.name == *k && matches!(p.location, Location::JsonBody))
                    })
                };
                if all_known {
                    continue;
                }
                // The same object repeated on the page (a list of records,
                // a documented example) probes the same keys again.
                let mut key_set = keys.clone();
                key_set.sort();
                if !seen_key_sets.insert(key_set) {
                    continue;
                }

                // Each probe re-sends the whole object, so cost is keys^2 bytes;
                // probe only the first MAX_FORM_FIELDS keys (full body kept).
                let fields = shared_fields(full.to_string());
                for key in keys.iter().take(MAX_FORM_FIELDS) {
                    let param = json_param(target, key, &fields);
                    batch.extend(probe_json_key(&client, target, param, &semaphore).await);
                }
            }
        }
    }

    // Also detect JSON POST endpoints from JavaScript (XHR / fetch with JSON.stringify)
    // Look for patterns like: JSON.stringify({"key":"value",...})
    {
        let re = json_stringify_regex();
        let mut seen_key_sets: HashSet<Vec<String>> = HashSet::new();
        for caps in re.captures_iter(html) {
            if seen_key_sets.len() >= MAX_DISTINCT_FORMS {
                break;
            }
            if let Some(inner) = caps.get(1) {
                // Parse key names from the JSON-like object literal
                let key_re = json_key_regex();
                let mut json_fields: Vec<(String, String)> = Vec::new();
                for kcap in key_re.captures_iter(inner.as_str()) {
                    if let Some(k) = kcap.get(1) {
                        json_fields.push((k.as_str().to_string(), "a".to_string()));
                    }
                }
                if json_fields.is_empty() {
                    continue;
                }
                let key_set: Vec<String> = json_fields.iter().map(|(k, _)| k.clone()).collect();
                if !seen_key_sets.insert(key_set) {
                    continue;
                }

                let object: serde_json::Map<_, _> = json_fields
                    .iter()
                    .map(|(name, value)| (name.clone(), value.clone().into()))
                    .collect();
                let fields = shared_fields(serde_json::Value::Object(object).to_string());
                for (name, _) in json_fields.iter().take(MAX_FORM_FIELDS) {
                    let param = json_param(target, name, &fields);
                    batch.extend(probe_json_key(&client, target, param, &semaphore).await);
                }
            }
        }
    }

    if !batch.is_empty() {
        let mut guard = reflection_params.lock().await;
        guard.extend(batch);
    }
}

/// Most fields per page asked for next to a value of their type; see
/// [`kept_value::find_wrapping`](crate::parameter_analysis::kept_value).
const MAX_TYPED_PROBES: usize = 100;

/// Every payload is sent with the other fields of its form. Past this size only
/// a page made for the purpose has that much, and the parameter goes alone.
const MAX_FIELDS_LEN: usize = 64 * 1024;

#[derive(Clone, Copy, PartialEq, Eq)]
enum ControlKind {
    Text,
    Password,
    /// Its value is one of a few, or a file.
    Fixed,
    /// The first button that submits the form.
    Submit,
    /// Sent only when it is the parameter under test: a browser submits one
    /// button, and the second one may well be "Delete".
    Unsent,
}

struct Control {
    name: String,
    value: String,
    kind: ControlKind,
    required: bool,
    /// A checkbox that the page does not tick. A browser leaves it out, and it may
    /// well say "delete".
    unticked: bool,
    /// What an empty field takes, where its type or name says so.
    sample: Option<&'static str>,
    hidden: bool,
    /// It carries a token the server issued for this rendering of the page.
    token: bool,
}

impl Control {
    /// A value of the kind this field asks for, if it asks for any.
    fn typed_value(&self) -> Option<&str> {
        self.sample.map(|sample| match &*self.value {
            "" => sample,
            value => value,
        })
    }

    /// The value, or what a user would have to type into the empty field.
    fn filled_value(&self) -> &str {
        match self.kind {
            ControlKind::Text | ControlKind::Password if self.value.is_empty() => {
                self.sample.unwrap_or("a")
            }
            _ => &self.value,
        }
    }

    fn value_to_send(&self, fill: bool) -> &str {
        if fill {
            self.filled_value()
        } else {
            &self.value
        }
    }
}

/// The forms taken from a page so far.
#[derive(Default)]
pub(crate) struct SeenForms(HashMap<String, HashSet<Vec<String>>>);

impl SeenForms {
    /// Most forms of one shape that are taken. Each costs what the first one does.
    const MAX_ALIKE: usize = 4;

    /// Whether a form is not one of those before once more, as there is one per
    /// product or comment. `shape` has its action and field names. Forms alike in
    /// that can still do different things, and `hidden` fields say so.
    pub(crate) fn is_new<'a>(
        &mut self,
        shape: String,
        hidden: impl Iterator<Item = (&'a str, &'a str)>,
    ) -> bool {
        let purpose = hidden
            .filter(|(_, value)| is_purpose(value))
            .map(|(name, value)| format!("{name}={value}"))
            .collect();
        let alike = self.0.entry(shape).or_default();
        alike.len() < Self::MAX_ALIKE && alike.insert(purpose)
    }
}

/// Whether the value of a field can say what its form is for: `set_name`,
/// `user.login`. One with a digit rather tells a row from the next.
pub(super) fn is_purpose(value: &str) -> bool {
    value.len() <= 40
        && value.starts_with(|c: char| c.is_ascii_alphabetic())
        && value
            .chars()
            .all(|c| c.is_ascii_alphabetic() || "_-.:".contains(c))
}

/// Whether `form`, which goes to `action`, is there to end the session, and with it
/// all that a scan behind a login can reach.
pub(crate) fn logs_out(action: &url::Url, form: scraper::ElementRef) -> bool {
    use crate::scanning::stored_pages::{is_logout, names_logout};
    let path = action.path().trim_end_matches('/');
    let is_typed_in = form
        .select(selectors::input_textarea_select())
        .any(|field| kind_of(&field) == ControlKind::Text);
    // Visitors and loans are signed out too, by a name.
    let signs_out = |text: &str| is_typed_in && text.to_ascii_lowercase().contains("sign");
    let names_logout = |text: &str| names_logout(text) && !signs_out(text);
    let is_logout = |text: &str| is_logout(text) && !signs_out(text);
    let mut buttons = form
        .select(selectors::form_button())
        .filter(submits)
        .peekable();
    path.rsplit('/').next().is_some_and(names_logout)
        || path.split('/').any(is_logout)
        // Not the page to go to afterwards.
        || action.query_pairs().any(|(name, value)| {
            names_logout(&value) && !value.contains('/') || name.eq_ignore_ascii_case("logout")
        })
        || form.select(selectors::input_textarea_select()).any(|field| {
            let attr = |name| field.value().attr(name).unwrap_or_default();
            let value = attr("value");
            attr("type").eq_ignore_ascii_case("hidden")
                && (is_purpose(value) && names_logout(value)
                    || is_logout(attr("name")) && !matches!(value, "" | "0" | "false"))
        })
        // One form may hold the whole page.
        || !is_typed_in
            && buttons.peek().is_some()
            && buttons.all(|button| is_logout_button(&button))
}

/// Whether `node` is a button that logs out, by its name or by what it says.
pub(crate) fn is_logout_button(node: &scraper::ElementRef) -> bool {
    use crate::scanning::stored_pages::names_logout;
    is_button(node)
        && (["name", "value", "alt", "title"].iter())
            .filter_map(|attr| node.value().attr(attr))
            .chain(node.text())
            .any(names_logout)
}

fn is_button(node: &scraper::ElementRef) -> bool {
    submits(node)
        || node.value().name() == "button"
        || (node.value().attr("type"))
            .is_some_and(|t| t.eq_ignore_ascii_case("button") || t.eq_ignore_ascii_case("reset"))
}

/// Whether `node` is a button that submits its form.
fn submits(node: &scraper::ElementRef) -> bool {
    let input_type = node.value().attr("type").unwrap_or_default();
    match node.value().name() {
        "button" => {
            !input_type.eq_ignore_ascii_case("button") && !input_type.eq_ignore_ascii_case("reset")
        }
        "input" => {
            input_type.eq_ignore_ascii_case("submit") || input_type.eq_ignore_ascii_case("image")
        }
        _ => false,
    }
}

/// The button that submits `form`: the first one, named or not, that does not log out.
pub(crate) fn submit_button(form: scraper::ElementRef) -> Option<scraper::ElementRef> {
    form.select(selectors::form_button())
        .find(|node| submits(node) && !is_logout_button(node))
}

/// Whether a browser that submits the form with the button `submit` leaves out `node`,
/// or it logs out.
pub(crate) fn is_left_out(
    node: &scraper::ElementRef,
    submit: Option<&scraper::ElementRef>,
) -> bool {
    is_logout_button(node) || is_button(node) && submit != Some(node)
}

/// The `type` of a form control in lower case, or the name of its element.
fn control_type(node: &scraper::ElementRef) -> String {
    let element = node.value();
    match element.name() {
        "input" => element.attr("type").unwrap_or("text"),
        "button" => element.attr("type").unwrap_or("submit"),
        other => other,
    }
    .to_ascii_lowercase()
}

fn kind_of(node: &scraper::ElementRef) -> ControlKind {
    match control_type(node).as_str() {
        "submit" | "image" => ControlKind::Submit,
        "button" | "reset" => ControlKind::Unsent,
        "password" => ControlKind::Password,
        "hidden" | "checkbox" | "radio" | "file" | "select" | "color" => ControlKind::Fixed,
        _ => ControlKind::Text,
    }
}

/// How often `html` has the marker as the value of a form field, of the one called
/// `name` if given.
fn markers_in_fields(html: &str, name: Option<&str>) -> usize {
    let marker = crate::scanning::markers::inner_marker();
    let document = crate::utils::html::parse_document_bounded(html);
    document
        .select(selectors::input_textarea_select())
        .filter(|field| name.is_none_or(|name| field.value().attr("name") == Some(name)))
        .map(|field| control_value(&field).matches(marker).count())
        .sum()
}

/// Whether `html` shows the marker nowhere but in form fields.
fn has_markers_in_fields_only(html: &str) -> bool {
    let shown = html
        .matches(crate::scanning::markers::inner_marker())
        .count();
    shown == 0 || shown <= markers_in_fields(html, None)
}

/// The named controls of `form`, each name once: of the radio buttons the
/// checked one, else the first. Without the buttons that log out.
fn controls_of(form: scraper::ElementRef) -> Vec<Control> {
    let mut out: Vec<Control> = Vec::new();
    let mut index_of: HashMap<String, usize> = HashMap::new();
    let submit = submit_button(form);
    for node in form.select(selectors::input_textarea_select()) {
        let element = node.value();
        let name = element.attr("name").unwrap_or("");
        if name.is_empty() || is_logout_button(&node) {
            continue;
        }
        let input_type = control_type(&node);
        let kind = match kind_of(&node) {
            ControlKind::Submit if submit != Some(node) => ControlKind::Unsent,
            kind => kind,
        };
        let value = control_value(&node);
        if let Some(&index) = index_of.get(name) {
            if element.attr("checked").is_some() {
                out[index].value = value;
                out[index].unticked = false;
            }
            continue;
        }
        index_of.insert(name.to_string(), out.len());
        out.push(Control {
            sample: (kind == ControlKind::Text)
                .then(|| crate::parameter_analysis::kept_value::sample_for_field(&input_type, name))
                .flatten(),
            hidden: input_type == "hidden",
            token: input_type == "hidden" && is_token_field(name, &value),
            name: name.to_string(),
            value,
            kind,
            required: element.attr("required").is_some(),
            unticked: input_type == "checkbox" && element.attr("checked").is_none(),
        });
    }
    out
}

/// The value a browser submits for an untouched control. For a `<select>` with
/// nothing selected, the first choice that is not empty: the empty one is the
/// "please choose" that a handler refuses.
pub(crate) fn control_value(node: &scraper::ElementRef) -> String {
    use crate::utils::html::own_text;
    let element = node.value();
    match element.name() {
        "textarea" => own_text(*node),
        "select" => {
            let value = |option: scraper::ElementRef| match option.value().attr("value") {
                Some(value) => value.to_string(),
                None => own_text(option).trim().to_string(),
            };
            let mut first = None;
            for option in node.select(selectors::option()) {
                if option.value().attr("selected").is_some() {
                    return value(option);
                }
                if first.is_none() {
                    first = Some(value(option)).filter(|v| !v.is_empty());
                }
            }
            first.unwrap_or_default()
        }
        _ => {
            let ticked = element.attr("type").is_some_and(|t| {
                t.eq_ignore_ascii_case("checkbox") || t.eq_ignore_ascii_case("radio")
            });
            let default = if ticked { "on" } else { "" };
            element.attr("value").unwrap_or(default).to_string()
        }
    }
}

pub(crate) fn encode_pairs<'a>(pairs: impl IntoIterator<Item = (&'a str, &'a str)>) -> String {
    let mut out = String::new();
    for (name, value) in pairs {
        if !out.is_empty() {
            out.push('&');
        }
        // Not `+` for a space: the multipart builder reads only `%20`.
        out.push_str(&urlencoding::encode(name));
        out.push('=');
        out.push_str(&urlencoding::encode(value));
    }
    out
}

/// [`Param::form_fields`] for a form. An empty field gets a value, and an unticked
/// box is ticked, where the page says that it is required, with `fill` everywhere.
///
/// Not in a form with a password, which could open an account: that one goes as
/// it is on the page unless `fill` asks for more.
fn submitted_fields(controls: &[Control], fill: bool) -> Option<Arc<str>> {
    let has_password = controls.iter().any(|c| c.kind == ControlKind::Password);
    let complete = |c: &Control| fill || (c.required && !has_password);
    shared_fields(encode_pairs(
        controls
            .iter()
            .filter(|c| c.kind != ControlKind::Unsent && (!c.unticked || complete(c)))
            .map(|c| (c.name.as_str(), c.value_to_send(complete(c)))),
    ))
}

fn shared_fields(fields: String) -> Option<Arc<str>> {
    (fields.len() <= MAX_FIELDS_LEN).then(|| fields.into())
}

/// The key `name` of a JSON object that the page sends or documents.
fn json_param(target: &Target, name: &str, fields: &Option<Arc<str>>) -> Param {
    Param {
        form_action_url: Some(target.url.to_string()),
        form_origin_url: Some(target.url.to_string()),
        form_fields: fields.clone(),
        ..Param::new(name.to_string(), "a".to_string(), Location::JsonBody)
    }
}

async fn probe_json_key(
    client: &reqwest::Client,
    target: &Target,
    param: Param,
    semaphore: &Semaphore,
) -> Option<Param> {
    let _permit = semaphore.acquire().await.expect("acquire semaphore permit");
    let marker = crate::scanning::markers::bracketed_marker();
    let text = fetch_injection(client, target, &param, marker).await;
    if target.delay > 0 {
        sleep(Duration::from_millis(target.delay)).await;
    }
    form_field_param(text, false, param)
}

/// Turn one form-field probe response into a discovered param: kept with its
/// reflection analysis when the marker echoed, kept bare when it did not but
/// `keep_unreflected` asks for it (`--sxss`, see [`check_form_discovery_with`]),
/// dropped otherwise. A probe that never got a response keeps nothing either
/// way — an unreachable form is not evidence of a stored sink.
fn form_field_param(text: Option<String>, keep_unreflected: bool, param: Param) -> Option<Param> {
    let text = text?;
    if crate::scanning::markers::probe_reflected(&text) {
        Some(param.with_reflection_analysis(&text))
    } else {
        keep_unreflected.then_some(param)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn controls_are_read_as_a_browser_submits_them() {
        let page = r#"<form>
        <input name=r type=radio value=1><input name=r type=radio value=2 checked>
        <input name=box type=checkbox><input name=plain type=reset value=R>
        <select name=s><option value=a>A</option><option value=b selected>B</option></select>
        <input type=email name=x><input type=number name=n value=7><input>
        <input type=submit name=one value=1><input type=submit name=two value=2></form>"#;
        let document = scraper::Html::parse_document(page);
        let controls = controls_of(document.select(selectors::form()).next().unwrap());
        let names: Vec<&str> = controls.iter().map(|c| &*c.name).collect();
        assert_eq!(names, ["r", "box", "plain", "s", "x", "n", "one", "two"]);
        let fields = |fill| submitted_fields(&controls, fill).unwrap().to_string();
        assert_eq!(fields(false), "r=2&s=b&x=&n=7&one=1");
        assert_eq!(fields(true), "r=2&box=on&s=b&x=a%40example.com&n=7&one=1");
        assert_eq!(controls[5].typed_value(), Some("7"));
        // A page made to be large does not make every payload request large.
        assert!(shared_fields("a".repeat(MAX_FIELDS_LEN + 1)).is_none());
    }
}
