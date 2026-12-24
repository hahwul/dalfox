//! Pages that show the value of any name, in a canonical link for example: the
//! names they know are kept next to `any`.

use super::*;
use axum::response::IntoResponse;
use std::sync::atomic::{AtomicUsize, Ordering};

type Pairs = Vec<(String, String)>;

async fn serve(
    page: impl Fn(&Pairs) -> axum::response::Response + Clone + Send + Sync + 'static,
) -> (Target, Arc<AtomicUsize>) {
    let requests = Arc::new(AtomicUsize::new(0));
    let count = requests.clone();
    let app = Router::new().route(
        "/",
        get(move |Query(pairs): Query<Pairs>| {
            count.fetch_add(1, Ordering::Relaxed);
            std::future::ready(page(&pairs))
        }),
    );
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    let mut target = parse_target(&format!("http://{addr}/")).unwrap();
    target.workers = 1;
    (target, requests)
}

/// The names found in a list of `count` made-up words and `kw`, and the requests.
async fn mined(
    count: usize,
    page: impl Fn(&Pairs) -> axum::response::Response + Clone + Send + Sync + 'static,
) -> (Vec<String>, usize) {
    let (target, requests) = serve(page).await;
    let mut words: Vec<String> = (0..count).map(|i| format!("an_{i}")).collect();
    words.insert(count / 2, "kw".to_string());
    let wordlist = TempWordlist::new("own-place", &words.join("\n"));
    let args = EngineOptions {
        mining_dict_word: Some(wordlist.as_str()),
        ..default_scan_args()
    };
    let params = Arc::new(Mutex::new(Vec::new()));
    let limit = Arc::new(Semaphore::new(1));
    probe_dictionary_params(&target, &args, params.clone(), limit, None).await;
    let mut names: Vec<String> = params.lock().await.iter().map(|p| p.name.clone()).collect();
    names.sort();
    (names, requests.load(Ordering::Relaxed))
}

fn value<'a>(pairs: &'a Pairs, name: &str) -> &'a str {
    pairs
        .iter()
        .find(|(key, _)| key == name)
        .map_or("", |(_, value)| value)
}

fn canonical(pairs: &Pairs) -> String {
    let query: Vec<String> = pairs.iter().map(|(k, v)| format!("{k}={v}")).collect();
    format!("<link rel=canonical href=\"/?{}\">", query.join("&amp;"))
}

#[tokio::test]
async fn a_name_shown_once_more_than_any_other_is_kept() {
    let (names, requests) = mined(40, |pairs| {
        Html(format!("{}<p>{}</p>", canonical(pairs), value(pairs, "kw"))).into_response()
    })
    .await;
    assert_eq!(names, ["any", "kw"]);
    assert_eq!(
        requests,
        SENTINEL_PROBE_COUNT + 1 + 1,
        "sentinels, one clean page and one bucket"
    );
}

/// A list too short for the check up front is folded after its names were found.
#[tokio::test]
async fn a_fold_at_the_end_keeps_it_too() {
    let (names, _) = mined(SENTINEL_PROBE_COUNT * 5 - 1, |pairs| {
        Html(format!("{}<p>{}</p>", canonical(pairs), value(pairs, "kw"))).into_response()
    })
    .await;
    assert_eq!(names, ["any", "kw"]);
}

/// Every value is shown once here. The other fields are hidden ones.
#[tokio::test]
async fn a_name_shown_in_another_place_is_kept() {
    let (names, _) = mined(40, |pairs| {
        let mut body = format!("<form><input name=\"kw\" value=\"{}\">", value(pairs, "kw"));
        for (i, (k, v)) in pairs.iter().enumerate().filter(|(_, (k, _))| k != "kw") {
            body += &format!("<input type=\"hidden\" id=\"f{i}\" name=\"{k}\" value=\"{v}\">");
        }
        Html(body).into_response()
    })
    .await;
    assert_eq!(names, ["any", "kw"]);
}

/// Sorting puts a name of the list (`an_0`) first, with other text before it than the
/// rest has, and rows may differ from one another.
#[tokio::test]
async fn names_all_shown_alike_stay_folded() {
    let sorted = |pairs: &Pairs, join: &str| {
        let mut query: Vec<String> = pairs.iter().map(|(k, v)| format!("{k}={v}")).collect();
        query.sort();
        query.join(join)
    };
    let link = move |pairs: &Pairs| {
        Html(format!("<a href=\"/?{}\">", sorted(pairs, "&amp;"))).into_response()
    };
    assert_eq!(mined(40, link).await.0, ["any"]);
    let script = move |pairs: &Pairs| {
        let query = sorted(pairs, "\\u0026");
        Html(format!("<script>u='\\/?{query}'</script>")).into_response()
    };
    assert_eq!(mined(40, script).await.0, ["any"]);
    let list = |pairs: &Pairs| {
        let mut pairs = pairs.clone();
        pairs.sort();
        let values: Vec<&str> = pairs.iter().map(|(_, v)| v.as_str()).collect();
        Html(format!("<h1>Filters: {}</h1>", values.join(" / "))).into_response()
    };
    assert_eq!(mined(40, list).await.0, ["any"]);
    let rows = |pairs: &Pairs| {
        let rows = pairs.iter().enumerate().map(|(i, (k, v))| {
            let class = if i % 2 == 0 { "odd" } else { "even" };
            format!("<input class=\"{class}\" name=\"{k}\" value=\"{v}\">")
        });
        Html(rows.collect::<String>()).into_response()
    };
    assert_eq!(mined(40, rows).await.0, ["any"]);
}

/// `an_3` sends the visitor away and takes the query along: the page itself
/// was not seen, so nothing is known about the names sent with it.
#[tokio::test]
async fn a_redirect_one_name_asks_for_does_not_hide_the_others() {
    let (names, _) = mined(40, |pairs| {
        if pairs.iter().any(|(k, _)| k == "an_3") {
            let rest: Pairs = pairs.iter().filter(|(k, _)| k != "an_3").cloned().collect();
            let query: Vec<String> = rest.iter().map(|(k, v)| format!("{k}={v}")).collect();
            return (
                axum::http::StatusCode::FOUND,
                [("location", format!("/?{}", query.join("&")))],
            )
                .into_response();
        }
        Html(format!("{}<p>{}</p>", canonical(pairs), value(pairs, "kw"))).into_response()
    })
    .await;
    assert_eq!(names, ["any", "kw"]);
}

/// A page that shows a single name but never a whole bucket costs a bounded
/// number of requests.
#[tokio::test]
async fn a_page_that_never_shows_the_bucket_is_left() {
    let (names, requests) = mined(400, |pairs| {
        let shown = if pairs.len() == 1 {
            canonical(pairs)
        } else {
            "no".into()
        };
        Html(shown).into_response()
    })
    .await;
    assert_eq!(names, ["any"]);
    assert!(requests <= 45, "{requests}");
}

/// A name from a script is a guess. Its own place on the page makes it more,
/// also when the page's fields are just enough to be folded at the end.
#[tokio::test]
async fn a_guessed_name_with_its_own_place_is_kept() {
    for (fields, expected) in [(0, vec!["term"]), (15, vec!["any", "term"])] {
        let (target, _) = serve(move |pairs| {
            let script = r#"<script>var c={"term":"a","theme":"b"}</script>"#;
            let form: String = (0..fields).map(|i| format!("<input name=f{i}>")).collect();
            let own = value(pairs, "term");
            Html(format!("{}{form}{script}<p>{own}</p>", canonical(pairs))).into_response()
        })
        .await;
        let params = Arc::new(Mutex::new(Vec::new()));
        let limit = Arc::new(Semaphore::new(1));
        probe_response_id_params(&target, &default_scan_args(), params.clone(), limit, None).await;
        let params = params.lock().await;
        let mut names: Vec<&str> = params.iter().map(|p| p.name.as_str()).collect();
        names.sort();
        assert_eq!(names, expected);
    }
}

fn fields_of_its_own(pairs: &Pairs, known: impl Fn(&str) -> bool) -> String {
    let field = |(i, (k, v)): (usize, &(String, String))| match known(k) {
        true => format!("<input name=\"{k}\" value=\"{v}\">"),
        false => format!("<input type=\"hidden\" id=\"f{i}\" name=\"{k}\" value=\"{v}\">"),
    };
    pairs.iter().enumerate().map(field).collect()
}

/// A search page with a dozen fields, all of which come first in the list.
#[tokio::test]
async fn a_page_may_know_a_dozen_names() {
    let known = |name: &str| name == "kw" || (name.len() == 4 && name.starts_with("an_"));
    let (names, _) = mined(63, move |pairs| {
        Html(fields_of_its_own(pairs, known)).into_response()
    })
    .await;
    assert_eq!(names.len(), 12, "{names:?}");
    assert!(names.contains(&"kw".to_string()));
}

/// The page lists the first parameters it gets, whatever their names.
#[tokio::test]
async fn the_first_names_of_a_list_are_not_known_ones() {
    let (names, _) = mined(63, |pairs| {
        let mut pairs = pairs.clone();
        pairs.sort();
        let shown = pairs.iter().take(18).map(|(k, v)| format!("<li>{k}: {v}"));
        Html(shown.collect::<String>()).into_response()
    })
    .await;
    assert_eq!(names, ["any"]);
}

/// IIS takes 2 KB of query. Every bucket of the first round is refused.
#[tokio::test]
async fn a_long_list_gets_through_a_limit_on_the_query() {
    let (names, _) = mined(2600, |pairs| {
        if canonical(pairs).len() > 2300 {
            return axum::http::StatusCode::NOT_FOUND.into_response();
        }
        Html(format!("{}<p>{}</p>", canonical(pairs), value(pairs, "kw"))).into_response()
    })
    .await;
    assert_eq!(names, ["any", "kw"]);
}
