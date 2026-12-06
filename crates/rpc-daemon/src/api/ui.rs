//! Embedded dashboard assets. Plain HTML/CSS/JS without a build step; total size is far below the 1.5 MiB budget.

use super::send;
use std::io;
use std::net::TcpStream;

const INDEX: &[u8] = include_bytes!("../../ui/index.html");
const SCRIPT: &[u8] = include_bytes!("../../ui/app.js");
const STYLE: &[u8] = include_bytes!("../../ui/app.css");

fn asset(path: &str) -> Option<(&'static str, &'static [u8])> {
    match path {
        "/" | "/ui" | "/ui/" | "/ui/index.html" => Some(("text/html; charset=utf-8", INDEX)),
        "/ui/app.js" => Some(("text/javascript; charset=utf-8", SCRIPT)),
        "/ui/app.css" => Some(("text/css; charset=utf-8", STYLE)),
        _ => None,
    }
}

pub(super) fn serve(stream: TcpStream, path: &str) -> io::Result<()> {
    match asset(path) {
        Some((content_type, body)) => send(stream, 200, content_type, body, None),
        None => send(
            stream,
            404,
            "application/json",
            br#"{"message":"not found"}"#,
            None,
        ),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn assets_fit_the_size_budget_and_avoid_inline_code() {
        let total: usize = [INDEX, SCRIPT, STYLE].iter().map(|asset| asset.len()).sum();
        assert!(total < 1_500_000);
        let index = std::str::from_utf8(INDEX).unwrap();
        // The CSP forbids inline script and style, so the shell must reference external files only.
        assert!(!index.contains("<style") && !index.contains("onclick="));
        assert!(index.contains("/ui/app.js") && index.contains("/ui/app.css"));
        assert!(asset("/ui/missing").is_none());
    }
}
