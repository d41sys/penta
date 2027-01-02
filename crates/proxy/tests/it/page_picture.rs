//! A recorded page drawn as a picture. Needs a Chromium-family browser; each test returns early
//! when none is installed.

use std::collections::HashMap;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use proxy::browser::{
    BrowserError, PagePicture, PictureView, RecordedPage, find_chromium, page_picture,
};
use proxy::recorded::RecordedPart;
use tokio::net::TcpListener;

type TestResult = Result<(), Box<dyn std::error::Error>>;

const STILL: PictureView = PictureView {
    phone: false,
    scripts: false,
};

/// An address that is live, and how often it was reached.
async fn live_site() -> std::io::Result<(String, Arc<AtomicUsize>)> {
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let origin = format!("http://{}", listener.local_addr()?);
    let seen = Arc::new(AtomicUsize::new(0));
    let counter = Arc::clone(&seen);
    tokio::spawn(async move {
        while listener.accept().await.is_ok() {
            counter.fetch_add(1, Ordering::SeqCst);
        }
    });
    Ok((origin, seen))
}

/// Draw `body` as the page at `origin`/login, with `held` (path, type, body) as its parts.
async fn draw(
    origin: &str,
    headers: &[(&str, &str)],
    body: &str,
    held: &[(&str, &str, &str)],
    view: PictureView,
    timeout: Duration,
) -> Option<Result<PagePicture, BrowserError>> {
    let Some(chrome) = find_chromium() else {
        eprintln!("no Chromium-family browser installed; skipping");
        return None;
    };
    let headers: Vec<_> = [("content-type", "text/html; charset=utf-8")]
        .iter()
        .chain(headers)
        .map(|(n, v)| ((*n).to_string(), (*v).to_string()))
        .collect();
    let held: HashMap<_, _> = held
        .iter()
        .map(|(path, kind, body)| {
            let part = RecordedPart {
                headers: vec![("content-type".to_string(), (*kind).to_string())],
                body: body.as_bytes().to_vec(),
            };
            (format!("{origin}{path}"), part)
        })
        .collect();
    let part = Arc::new(move |url: &str| Ok(held.get(url).cloned()));
    let page = RecordedPage {
        url: &format!("{origin}/login"),
        status: 200,
        headers: &headers,
        body: body.as_bytes(),
    };
    Some(page_picture(&chrome, page, part, view, timeout).await)
}

/// A picture's width and height, and one of its pixels as red, green and blue.
type Look = ((u32, u32), [u8; 3]);

fn look(png: &[u8], at: (u32, u32)) -> Result<Look, Box<dyn std::error::Error>> {
    let mut reader = png::Decoder::new(std::io::Cursor::new(png)).read_info()?;
    let mut pixels = vec![0; reader.output_buffer_size().ok_or("too large")?];
    let info = reader.next_frame(&mut pixels)?;
    let start = at.1 as usize * info.line_size + at.0 as usize * info.color_type.samples();
    let pixel = pixels.get(start..start + 3).ok_or("outside the picture")?;
    Ok(((info.width, info.height), pixel.try_into()?))
}

const LOGIN: &str = "<!doctype html><link rel=stylesheet href=/site.css><link rel=stylesheet \
    href=/gone.css><img src=/gone.png><form><input name=user></form><script \
    src=/app.js></script>";
const CSS: (&str, &str, &str) = ("/site.css", "text/css", "body{background:rgb(10,120,30)}");
const TURNS_RED: (&str, &str, &str) = (
    "/app.js",
    "text/javascript",
    "document.body.style.background='rgb(200,0,0)'",
);

#[tokio::test]
async fn a_page_wears_its_recorded_style_and_the_site_hears_nothing() -> TestResult {
    let (origin, seen) = live_site().await?;
    let held = [CSS, TURNS_RED];
    let limit = Duration::from_secs(20);
    let Some(still) = draw(&origin, &[], LOGIN, &held, STILL, limit).await else {
        return Ok(());
    };
    let still = still?;
    assert_eq!(look(&still.png, (1200, 700))?, ((1280, 800), [10, 120, 30]));
    assert_eq!((still.missing, still.cut, still.left), (2, false, false));

    let phone = PictureView {
        phone: true,
        scripts: true,
    };
    let narrow = format!("<meta name=viewport content='width=device-width'>{LOGIN}");
    let drawn = draw(&origin, &[], &narrow, &held, phone, limit).await;
    let drawn = drawn.ok_or("the browser is gone")??;
    assert_eq!(look(&drawn.png, (700, 1600))?, ((780, 1688), [200, 0, 0]));
    assert_eq!(seen.load(Ordering::SeqCst), 0);
    Ok(())
}

#[tokio::test]
async fn a_page_that_goes_elsewhere_is_drawn_where_it_was() -> TestResult {
    let (origin, seen) = live_site().await?;
    let headers = [("location", "/next"), ("refresh", "0;url=/next")];
    let body = "<body style='background:rgb(10,120,30)'><meta http-equiv=refresh \
        content='0;url=/next'><script>location='/next'</script>";
    let held = [("/next", "text/html", "<body style='background:red'>")];
    let view = PictureView {
        scripts: true,
        ..STILL
    };
    let Some(drawn) = draw(
        &origin,
        &headers,
        body,
        &held,
        view,
        Duration::from_secs(20),
    )
    .await
    else {
        return Ok(());
    };
    let drawn = drawn?;
    assert_eq!(look(&drawn.png, (600, 400))?.1, [10, 120, 30]);
    assert!(drawn.left);
    assert_eq!(seen.load(Ordering::SeqCst), 0);
    Ok(())
}

#[tokio::test]
async fn a_sandboxed_frame_runs_scripts_only_when_they_are_on() -> TestResult {
    let (origin, _) = live_site().await?;
    let red = "document.documentElement.style.background=&quot;rgb(200,0,0)&quot;";
    let frame = format!("<img src=/gone.png><script>{red}</script>");
    let style = "position:absolute;left:0;border:0;width:600px;height:300px";
    let page = format!(
        "<body style='background:rgb(10,120,30)'>\
         <iframe style='{style};top:0' sandbox=allow-scripts srcdoc=\"{frame}\"></iframe>\
         <iframe style='{style};top:300px' sandbox=allow-scripts \
         src=\"data:text/html,<script>{red}</script>\"></iframe>"
    );
    for (scripts, colour) in [(false, [10, 120, 30]), (true, [200, 0, 0])] {
        let view = PictureView { scripts, ..STILL };
        let Some(drawn) = draw(&origin, &[], &page, &[], view, Duration::from_secs(20)).await
        else {
            return Ok(());
        };
        let drawn = drawn?;
        assert_eq!(look(&drawn.png, (500, 200))?.1, colour, "scripts {scripts}");
        assert_eq!(look(&drawn.png, (500, 500))?.1, colour, "scripts {scripts}");
        // What the frame asks for is seen.
        assert_eq!(drawn.missing, 1);
    }
    Ok(())
}

#[tokio::test]
async fn a_page_that_cancels_requests_and_keeps_opening_dialogs_is_drawn() -> TestResult {
    let (origin, _) = live_site().await?;
    let view = PictureView {
        scripts: true,
        ..STILL
    };
    let page = "<body style='background:rgb(10,120,30)'><script>\
        for (let i = 0; i < 100; i++) {\
            const c = new AbortController();\
            fetch('/held?' + i, { signal: c.signal }).catch(() => {});\
            setTimeout(() => c.abort(), i % 10);\
        }\
        setInterval(() => alert(1), 50);</script>";
    let Some(drawn) = draw(&origin, &[], page, &[], view, Duration::from_secs(20)).await else {
        return Ok(());
    };
    assert_eq!(look(&drawn?.png, (600, 400))?.1, [10, 120, 30]);
    Ok(())
}

#[tokio::test]
async fn a_page_that_never_ends_stops_at_the_limit_and_a_long_one_is_cut() -> TestResult {
    let (origin, _) = live_site().await?;
    let view = PictureView {
        scripts: true,
        ..STILL
    };
    let limit = Duration::from_secs(3);
    let Some(endless) = draw(&origin, &[], "<script>for(;;);</script>", &[], view, limit).await
    else {
        return Ok(());
    };
    assert!(
        matches!(endless, Err(BrowserError::TooSlow(3))),
        "{endless:?}"
    );

    let long = "<div style='height:90000px;background:rgb(10,120,30)'>";
    let drawn = draw(&origin, &[], long, &[], STILL, Duration::from_secs(20)).await;
    let drawn = drawn.ok_or("the browser is gone")??;
    assert!(drawn.cut);
    assert_eq!(
        look(&drawn.png, (600, 4095))?,
        ((1280, 4096), [10, 120, 30])
    );
    Ok(())
}
