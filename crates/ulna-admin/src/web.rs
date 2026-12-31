//! The pages: files that `npx vite build` made. All are read at the start, so
//! a request can never reach another file.

use std::{collections::HashMap, fs, path::Path};

use aws_lc_rs::digest::{SHA256, digest};
use axum::{
    body::Bytes,
    http::{HeaderMap, HeaderValue, StatusCode, header},
    response::{IntoResponse, Response},
};
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};

const INDEX: &str = "/index.html";
/// Their names change with their content.
const IMMUTABLE: &str = "/_app/immutable/";

struct File {
    content: Bytes,
    content_type: &'static str,
    etag: HeaderValue,
}

pub struct Web(HashMap<String, File>);

impl Web {
    pub fn load(directory: &Path) -> Result<Self, String> {
        let mut files = HashMap::new();
        read(directory, "", &mut files)?;
        if !files.contains_key(INDEX) {
            return Err(format!("{}: there is no index.html", directory.display()));
        }
        Ok(Self(files))
    }

    /// All paths that are no files are pages, which index.html shows.
    pub fn answer(&self, path: &str, headers: &HeaderMap) -> Response {
        let file = match self.0.get(path) {
            None if path.starts_with("/_app/") => None,
            None => self.0.get(INDEX),
            found => found,
        };
        let Some(file) = file else {
            return StatusCode::NOT_FOUND.into_response();
        };
        let caching = if path.starts_with(IMMUTABLE) {
            "public, max-age=31536000, immutable"
        } else {
            "no-cache"
        };
        let common = [
            (header::ETAG, file.etag.clone()),
            (header::CACHE_CONTROL, HeaderValue::from_static(caching)),
        ];
        if headers.get(header::IF_NONE_MATCH) == Some(&file.etag) {
            return (StatusCode::NOT_MODIFIED, common).into_response();
        }
        let content_type = [(header::CONTENT_TYPE, file.content_type)];
        (common, content_type, file.content.clone()).into_response()
    }
}

fn read(directory: &Path, at: &str, files: &mut HashMap<String, File>) -> Result<(), String> {
    let problem = |e: std::io::Error| format!("{}: {e}", directory.display());
    for entry in fs::read_dir(directory).map_err(problem)? {
        let entry = entry.map_err(problem)?;
        let path = entry.path();
        let name = format!("{at}/{}", entry.file_name().to_string_lossy());
        if path.is_dir() {
            read(&path, &name, files)?;
            continue;
        }
        let content = fs::read(&path).map_err(|e| format!("{}: {e}", path.display()))?;
        let hash = URL_SAFE_NO_PAD.encode(digest(&SHA256, &content));
        let etag = HeaderValue::try_from(format!("\"{hash}\"")).map_err(|e| e.to_string())?;
        let file = File {
            content: content.into(),
            content_type: content_type(&name),
            etag,
        };
        files.insert(name, file);
    }
    Ok(())
}

fn content_type(name: &str) -> &'static str {
    match name.rsplit('.').next() {
        Some("html") => "text/html; charset=utf-8",
        Some("js") => "text/javascript; charset=utf-8",
        Some("css") => "text/css; charset=utf-8",
        Some("json") => "application/json",
        Some("svg") => "image/svg+xml",
        Some("txt" | "md") => "text/plain; charset=utf-8",
        _ => "application/octet-stream",
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn files_pages_and_nothing_else() {
        let directory = tempfile::tempdir().unwrap();
        assert!(Web::load(directory.path()).is_err());
        let immutable = directory.path().join("_app/immutable");
        fs::create_dir_all(&immutable).unwrap();
        fs::write(directory.path().join("index.html"), "page").unwrap();
        fs::write(immutable.join("a.js"), "script").unwrap();
        let web = Web::load(directory.path()).unwrap();

        let get = |path: &str| {
            let response = web.answer(path, &HeaderMap::new());
            let header = |name| {
                let value = response.headers().get(name);
                value.map_or("", |v| v.to_str().unwrap()).to_owned()
            };
            let caching = header(header::CACHE_CONTROL);
            (
                response.status().as_u16(),
                header(header::CONTENT_TYPE),
                caching,
            )
        };
        let page = (200, "text/html; charset=utf-8".into(), "no-cache".into());
        for path in [
            "/",
            "/index.html",
            "/supplicants/users/name/a%2Fb",
            "/../../etc/passwd",
        ] {
            assert_eq!(get(path), page, "{path}");
        }
        let (status, content_type, caching) = get("/_app/immutable/a.js");
        assert_eq!(
            (status, &*content_type),
            (200, "text/javascript; charset=utf-8")
        );
        assert!(caching.ends_with("immutable"));
        // A page in place of an old script would only confuse the browser.
        assert_eq!(get("/_app/immutable/old.js").0, 404);

        let mut headers = HeaderMap::new();
        let etag = web
            .answer("/", &headers)
            .headers()
            .get(header::ETAG)
            .cloned();
        headers.insert(header::IF_NONE_MATCH, etag.unwrap());
        assert_eq!(web.answer("/", &headers).status(), StatusCode::NOT_MODIFIED);
    }
}
