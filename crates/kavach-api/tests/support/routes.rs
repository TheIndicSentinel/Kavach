//! The routes of each listener, read two ways: from the routers' source
//! (`.route(...)` calls) and from `docs/openapi.yaml`. Shared by `openapi`
//! (the two agree) and `route_authz_matrix` (every route is guarded).
//! The including test must declare `mod contract;`.

use std::collections::{BTreeMap, BTreeSet};

use crate::contract;

pub type Routes = BTreeMap<String, BTreeSet<String>>;

fn source(file: &str) -> String {
    std::fs::read_to_string(format!("{}/src/{file}", env!("CARGO_MANIFEST_DIR"))).unwrap()
}

/// The body of `fn name` in `text` (to its closing brace at column 0).
fn function<'t>(text: &'t str, name: &str) -> &'t str {
    let start = text
        .find(&format!("fn {name}("))
        .unwrap_or_else(|| panic!("fn {name}"));
    let end = text[start..].find("\n}\n").unwrap() + start;
    &text[start..end]
}

/// `.route("path", get(…).post(…))` calls: path → methods.
fn routes_in(code: &str) -> Routes {
    let mut routes = Routes::new();
    let mut rest = code;
    while let Some(at) = rest.find(".route(") {
        let call = &rest[at + ".route(".len()..];
        // The call's own parentheses.
        let mut depth = 1;
        let end = call
            .char_indices()
            .find_map(|(i, c)| {
                match c {
                    '(' => depth += 1,
                    ')' => depth -= 1,
                    _ => {}
                }
                (depth == 0).then_some(i)
            })
            .unwrap();
        let call = &call[..end];
        let path = call.split('"').nth(1).unwrap().to_string();
        let methods = routes.entry(path).or_default();
        for method in ["get", "post", "put", "patch", "delete"] {
            let needle = format!("{method}(");
            let mut from = 0;
            while let Some(i) = call[from..].find(&needle) {
                let i = from + i;
                let before = call[..i].chars().last().unwrap_or(' ');
                if !(before.is_alphanumeric() || before == '_') {
                    methods.insert(method.to_string());
                }
                from = i + needle.len();
            }
        }
        rest = &rest[at + 1..];
    }
    routes
}

pub fn code_routes() -> BTreeMap<&'static str, Routes> {
    let http = source("http.rs");
    let dataplane = source("dataplane.rs");
    BTreeMap::from([
        ("operator", routes_in(function(&http, "router"))),
        ("agent", routes_in(function(&dataplane, "agent_router"))),
        ("sor", routes_in(function(&dataplane, "sor_router"))),
    ])
}

pub fn spec_routes() -> BTreeMap<&'static str, Routes> {
    let mut by_listener: BTreeMap<&'static str, Routes> = BTreeMap::new();
    for (path, item) in contract::spec()["paths"].as_object().unwrap() {
        let methods: BTreeSet<String> = ["get", "post", "put", "patch", "delete"]
            .into_iter()
            .filter(|m| item.get(*m).is_some())
            .map(str::to_string)
            .collect();
        for listener in contract::listeners(item) {
            let listener = match listener {
                "operator" => "operator",
                "agent" => "agent",
                "sor" => "sor",
                other => panic!("{path}: unknown listener {other}"),
            };
            by_listener
                .entry(listener)
                .or_default()
                .insert(path.clone(), methods.clone());
        }
    }
    by_listener
}

#[allow(dead_code)] // used by route_authz_matrix, not by openapi
/// Where the route scan could miss a route: a `.route(` outside the three
/// router functions, a path that is not a string literal, or a router
/// combinator that mounts routes the scan does not read. Each is returned
/// as a line naming the file; none is expected.
pub fn unscanned_routes() -> Vec<String> {
    let scanned = [
        ("http.rs", "router"),
        ("dataplane.rs", "agent_router"),
        ("dataplane.rs", "sor_router"),
    ];
    let dir = format!("{}/src", env!("CARGO_MANIFEST_DIR"));
    let mut files: Vec<String> = Vec::new();
    let mut stack = vec![std::path::PathBuf::from(&dir)];
    while let Some(at) = stack.pop() {
        for entry in std::fs::read_dir(at).unwrap() {
            let path = entry.unwrap().path();
            if path.is_dir() {
                stack.push(path);
            } else if path.extension().is_some_and(|e| e == "rs") {
                let relative = path.strip_prefix(&dir).unwrap();
                files.push(relative.to_string_lossy().into_owned());
            }
        }
    }
    let mut problems = Vec::new();
    for file in files {
        // A file's unit tests build their own routers.
        let text = &without_test_modules(&source(&file));
        for combinator in [
            ".merge(",
            ".nest(",
            ".nest_service(",
            ".route_service(",
            ".fallback_service(",
        ] {
            if text.contains(combinator) {
                problems.push(format!(
                    "{file}: {combinator}…) mounts routes the scan does not read"
                ));
            }
        }
        let inside: usize = scanned
            .iter()
            .filter(|(f, _)| *f == file)
            .map(|(_, name)| function(text, name).matches(".route(").count())
            .sum();
        let all = text.matches(".route(").count();
        if all != inside {
            problems.push(format!(
                "{file}: {} .route( call(s) outside the scanned router functions",
                all - inside
            ));
        }
        for (_, name) in scanned.iter().filter(|(f, _)| *f == file) {
            for call in function(text, name).split(".route(").skip(1) {
                if !call.trim_start().starts_with('"') {
                    problems.push(format!(
                        "{file}: fn {name}: a .route( path is not a string literal"
                    ));
                }
            }
            for fallback in function(text, name).split(".fallback(").skip(1) {
                let handler = fallback.split(')').next().unwrap().trim();
                // The console's static files and the not-found problem:
                // neither reaches an API handler.
                if !["crate::console::fallback", "crate::problem::not_found"].contains(&handler) {
                    problems.push(format!("{file}: fn {name}: unexpected fallback {handler}"));
                }
            }
        }
    }
    problems
}

/// `text` without its top-level `#[cfg(test)] mod … { … }` blocks.
fn without_test_modules(text: &str) -> String {
    let mut out = String::new();
    let mut rest = text;
    while let Some(at) = rest.find("#[cfg(test)]\nmod ") {
        out.push_str(&rest[..at]);
        let end = rest[at..].find("\n}\n").map_or(rest.len(), |e| at + e + 3);
        rest = &rest[end..];
    }
    out.push_str(rest);
    out
}
