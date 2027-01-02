use super::*;

fn outcome_of(tally: &Tally, harmless: Option<u16>) -> ParamOutcome {
    let param = Param::new("q".to_string(), String::new(), Location::Query);
    let mut outcome = ParamOutcome::untested(&param);
    tally.conclude(harmless, &mut outcome);
    outcome
}

fn tally_of(answers: &[(&str, bool, u16)]) -> Tally {
    let mut tally = Tally::default();
    for (payload, came_back, status) in answers {
        tally.note(payload, *came_back, *status, false);
    }
    tally
}

#[test]
fn the_most_common_answer_names_the_result() {
    let inert = [("<x>", true, 200), ("<x>", true, 200), ("<x>", false, 403)];
    let removed = [("<x>", false, 200), ("<x>", false, 200), ("<x>", true, 200)];
    let blocked = [("<x>", false, 403), ("<x>", false, 403), ("<x>", true, 200)];
    let failed = [("<x>", false, 0), ("<x>", false, 0)];
    for (answers, expected) in [
        (&inert[..], ParamResult::Inert),
        (&removed, ParamResult::Filtered),
        (&blocked, ParamResult::Blocked),
        (&failed, ParamResult::Failed),
    ] {
        let outcome = outcome_of(&tally_of(answers), Some(200));
        assert_eq!(outcome.result, expected, "{answers:?}");
    }
}

#[test]
fn a_tie_goes_to_the_less_reassuring_result() {
    let tally = tally_of(&[("<x>", true, 200), ("<x>", false, 403)]);
    assert_eq!(outcome_of(&tally, Some(200)).result, ParamResult::Blocked);
}

/// A WAF that refuses every sign lets `alert(1)` through. That says nothing of the page.
#[test]
fn payloads_without_a_sign_do_not_make_it_inert() {
    let mut answers = vec![("alert(1)", true, 200); 10];
    answers.extend([("<x>", false, 403); 3]);
    let outcome = outcome_of(&tally_of(&answers), Some(200));
    assert_eq!(outcome.result, ParamResult::Blocked);
    let replies = outcome.replies.expect("there were answers");
    assert_eq!((replies.inert, replies.blocked), (10, 3));
}

/// The page of a path that does not exist is a 404 for every value.
#[test]
fn the_usual_status_is_no_refusal() {
    let tally = tally_of(&[("<x>", false, 404), ("<x>", false, 404)]);
    assert_eq!(outcome_of(&tally, Some(404)).result, ParamResult::Filtered);
    assert_eq!(outcome_of(&tally, Some(200)).result, ParamResult::Blocked);
}

#[test]
fn a_redirect_counts_as_one_only_if_a_harmless_value_gets_it_too() {
    let tally = tally_of(&[("<x>", false, 302)]);
    assert_eq!(
        outcome_of(&tally, Some(302)).result,
        ParamResult::Redirected
    );
    assert_eq!(outcome_of(&tally, Some(200)).result, ParamResult::Blocked);
}

#[test]
fn a_block_page_with_status_200_is_a_refusal() {
    let mut tally = Tally::default();
    tally.note("<x>", false, 200, true);
    assert_eq!(outcome_of(&tally, Some(200)).result, ParamResult::Blocked);
}

#[test]
fn only_a_judged_result_can_be_conclusive() {
    let mut tally = tally_of(&[("<x>", true, 200)]);
    assert_eq!(outcome_of(&tally, Some(200)).conclusive, Some(false));
    tally.proven = true;
    assert_eq!(outcome_of(&tally, Some(200)).conclusive, Some(true));
    let failed = tally_of(&[("<x>", false, 0)]);
    assert_eq!(outcome_of(&failed, Some(200)).conclusive, None);
    // What is behind a WAF is not known, however much was sent.
    let mut blocked = tally_of(&[("<x>", false, 403)]);
    blocked.proven = true;
    assert_eq!(outcome_of(&blocked, Some(200)).conclusive, None);
}

/// Nothing with a `<` is sent to a page that takes it out, so all that is sent comes back.
#[test]
fn a_page_that_removes_markup_is_a_filter_although_the_rest_comes_back() {
    let mut param = Param::new("q".to_string(), String::new(), Location::Query);
    param.filter = Some(FilterFingerprint {
        allowed: vec!['"'],
        encoded: vec![],
        blocked: vec!['<', '>', '\\'],
        escaped: vec![],
    });
    let tally = tally_of(&[("\"a", true, 200)]);
    let mut outcome = ParamOutcome::untested(&param);
    tally.conclude(Some(200), &mut outcome);
    assert_eq!(outcome.result, ParamResult::Filtered);
    assert!(
        outcome.describe().contains("removes <>"),
        "{}",
        outcome.describe()
    );

    param.filter.as_mut().unwrap().blocked = vec!['\\'];
    let mut outcome = ParamOutcome::untested(&param);
    tally.conclude(Some(200), &mut outcome);
    assert_eq!(outcome.result, ParamResult::Inert);
}

#[test]
fn a_harmless_value_that_is_refused_is_told_from_one_that_is_not_shown() {
    for (status, expected) in [
        (None, ParamResult::Failed),
        (Some(0), ParamResult::Failed),
        (Some(403), ParamResult::Blocked),
        (Some(200), ParamResult::NotReflected),
        (Some(404), ParamResult::NotReflected),
        (Some(302), ParamResult::Redirected),
    ] {
        assert_eq!(ParamResult::without_value(status), expected, "{status:?}");
    }
}

#[test]
fn the_report_has_what_the_request_has_and_no_page_showed() {
    let target = crate::target_parser::parse_target("http://127.0.0.1/?q=1").unwrap();
    target.session.note_unshown("z", Location::Query, Some(200));
    target.session.note_unshown("a", Location::Query, None);
    let param = Param::new("q".to_string(), String::new(), Location::Query);
    let scanned = vec![("key".to_string(), ParamOutcome::untested(&param))];
    let outcomes = settle(
        &target,
        scanned,
        HashSet::from([("q", "Query"), ("a", "Body")]),
        false,
    );
    let told: Vec<_> = (outcomes.iter())
        .map(|outcome| (outcome.param.as_str(), outcome.result))
        .collect();
    assert_eq!(
        told,
        [
            ("q", ParamResult::Finding),
            ("a", ParamResult::Failed),
            ("z", ParamResult::NotReflected),
        ]
    );
}

/// Two forms may have a field of one name, and the finding is for one of them.
#[test]
fn a_finding_marks_only_its_own_form() {
    let target = crate::target_parser::parse_target("http://127.0.0.1/").unwrap();
    let of_form = |path: &str, result| {
        let mut param = Param::new("q".to_string(), String::new(), Location::Body);
        param.form_action_url = Some(format!("http://127.0.0.1{path}"));
        let mut outcome = ParamOutcome::untested(&param);
        outcome.result = result;
        outcome.conclusive = (result == ParamResult::Inert).then_some(true);
        (path.to_string(), outcome)
    };
    let settled = |scanned| settle(&target, scanned, HashSet::from([("q", "Body")]), false);
    let told = |outcomes: &[ParamOutcome]| -> Vec<_> {
        (outcomes.iter())
            .map(|outcome| (outcome.result, outcome.conclusive))
            .collect()
    };
    // The worker of the second one has reported it.
    let outcomes = settled(vec![
        of_form("/", ParamResult::Inert),
        of_form("/b", ParamResult::Finding),
    ]);
    let expected = [
        (ParamResult::Inert, Some(true)),
        (ParamResult::Finding, None),
    ];
    assert_eq!(told(&outcomes), expected);
    // Only an address that is not the one of the target is worth a word.
    assert_eq!(outcomes[0].action, None);
    assert_eq!(outcomes[1].action.as_deref(), Some("http://127.0.0.1/b"));

    // Nobody knows which one a callback is for, so neither is proven to be harmless.
    let outcomes = settled(vec![
        of_form("/a", ParamResult::Inert),
        of_form("/b", ParamResult::Inert),
    ]);
    assert_eq!(told(&outcomes), [(ParamResult::Inert, None); 2]);
}

/// A callback comes after the scan, which may have a finding for the other form already.
#[test]
fn a_late_finding_leaves_no_form_proven() {
    let callback = |method| {
        let mut finding = ScanResult::builder(crate::scanning::result::FindingType::Verified)
            .param("q")
            .detection_method(method)
            .build();
        finding.location = "Body".to_string();
        finding
    };
    for (method, left) in [
        (FindingMethod::Oob, None),
        (FindingMethod::DomVerification, Some(true)),
    ] {
        let of = |result| ParamOutcome::of("q", &Location::Body, result);
        let mut outcomes = [of(ParamResult::Finding), of(ParamResult::Inert)];
        outcomes[1].conclusive = Some(true);
        mark_results(&mut outcomes, [&callback(method)]);
        assert_eq!(outcomes[1].conclusive, left, "{method:?}");
    }
}

/// An error page may show what it refused, and a path without a page is an error for all values.
#[test]
fn an_echo_on_an_error_page_is_a_refusal_unless_every_value_gets_that_page() {
    let mut tally = tally_of(&[("<x>", true, 404), ("<y>", true, 404), ("z", true, 404)]);
    let told = |tally: &Tally, harmless| {
        let outcome = outcome_of(tally, harmless);
        let replies = outcome.replies.unwrap();
        (outcome.result, replies.inert, replies.blocked)
    };
    assert_eq!(told(&tally, Some(404)), (ParamResult::Inert, 3, 0));
    assert_eq!(told(&tally, Some(200)), (ParamResult::Blocked, 0, 3));
    assert_eq!(told(&tally, None), (ParamResult::Blocked, 0, 3));
    // Nor does a harmless value in a JSON body say anything of what was refused.
    tally.unseen = Some(ParamResult::Inert);
    assert_eq!(told(&tally, Some(200)), (ParamResult::Blocked, 0, 3));
}

/// A scan that sent all there is has proven nothing if a WAF refused it.
#[test]
fn a_full_list_is_conclusive_only_if_it_was_judged() {
    let sent_all = |answers: &[(&str, bool, u16)]| {
        let mut tally = tally_of(answers);
        tally.sent_all = true;
        let outcome = outcome_of(&tally, Some(200));
        (outcome.result, outcome.conclusive)
    };
    let (inert, refused, dead) = (("<x>", true, 200), ("<x>", false, 403), ("<x>", false, 0));
    let removed = ("<x>", false, 200);
    assert_eq!(
        sent_all(&[inert, removed, inert]),
        (ParamResult::Inert, Some(true))
    );
    assert_eq!(
        sent_all(&[inert, refused, refused]),
        (ParamResult::Blocked, None)
    );
    assert_eq!(sent_all(&[inert, dead, dead]), (ParamResult::Failed, None));
    let mixed = sent_all(&[removed, removed, refused]);
    assert_eq!(mixed, (ParamResult::Filtered, Some(false)));
}

/// `--deep-scan` sends payloads although the page does not show the value.
#[test]
fn a_value_that_is_never_shown_was_not_filtered() {
    let mut tally = tally_of(&[("<x>", false, 200), ("<y>", false, 200)]);
    tally.sent_all = true;
    tally.unseen = Some(ParamResult::NotReflected);
    let outcome = outcome_of(&tally, Some(200));
    assert_eq!(
        (outcome.result, outcome.conclusive),
        (ParamResult::NotReflected, None)
    );
    // A payload came back all the same.
    tally.note("<z>", true, 200, false);
    assert_eq!(outcome_of(&tally, Some(200)).result, ParamResult::Filtered);
    tally.reported = true;
    assert_eq!(outcome_of(&tally, Some(200)).result, ParamResult::Finding);
}

#[test]
fn a_parameter_that_nobody_asked_for_is_untested() {
    let target = crate::target_parser::parse_target("http://127.0.0.1/?q=1").unwrap();
    target.session.note_unasked("q", Location::Query);
    let settled = |is_stored| settle(&target, vec![], HashSet::new(), is_stored);
    assert_eq!(settled(false)[0].result, ParamResult::Incomplete);
    // That the response does not show it says nothing of the pages that may.
    target.session.retain_unshown(|_, _| false);
    target.session.note_unshown("q", Location::Query, Some(200));
    assert_eq!(settled(false)[0].result, ParamResult::NotReflected);
    assert_eq!(settled(true)[0].result, ParamResult::Incomplete);
}

#[test]
fn of_two_scans_of_a_target_the_one_that_got_further_counts() {
    let of = |result| [ParamOutcome::of("q", &Location::Query, result)];
    let (done, cut) = (of(ParamResult::Inert), of(ParamResult::Incomplete));
    assert!(tells_more(&done, &cut) && !tells_more(&cut, &done));
    assert!(tells_more(&done, &done) && tells_more(&cut, &[]));
    assert!(!tells_more(&[], &done) && tells_more(&[], &[]));
}

#[test]
fn a_finding_from_a_script_or_a_callback_marks_its_parameter() {
    let of = |name: &str, location| ParamOutcome::of(name, &location, ParamResult::NotReflected);
    let mut outcomes = [
        of("q", Location::Query),
        of("q", Location::Body),
        of("X-Id", Location::Header),
        of("z", Location::Query),
    ];
    // A script read the first one from the address of the page, which has no location.
    let findings = HashSet::from([("q", ""), ("X-Id", "Header"), ("location.hash", "")]);
    mark_found(&mut outcomes, &findings, false);
    let is_found = outcomes.map(|outcome| outcome.result == ParamResult::Finding);
    assert_eq!(is_found, [true, false, true, false]);
}
