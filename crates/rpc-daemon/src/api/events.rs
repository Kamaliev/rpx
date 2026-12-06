use super::{ApiState, Request, json_error, percent_decode, query_param, rest};
use serde_json::json;
use std::io::{self, Write};
use std::net::TcpStream;
use std::time::{Duration, Instant};

struct Topic<'a> {
    path: &'a str,
    operation: &'static str,
    parameter: Option<String>,
    interval: Duration,
    due: Instant,
}

fn topics(input: &str) -> Option<Vec<Topic<'_>>> {
    let now = Instant::now();
    let mut topics: Vec<Topic<'_>> = Vec::new();
    for spec in input.split(',') {
        let (period, path) = spec.split_once(':')?;
        let interval = Duration::from_millis(period.parse::<u64>().ok()?.clamp(2000, 30_000));
        let (operation, parameter) = rest::live_topic(path)?;
        if let Some(topic) = topics.iter_mut().find(|topic| topic.path == path) {
            topic.interval = topic.interval.min(interval);
        } else {
            if topics.len() == 16 {
                return None;
            }
            topics.push(Topic {
                path,
                operation,
                parameter,
                interval,
                due: now,
            });
        }
    }
    Some(topics)
}

pub(super) fn serve(mut stream: TcpStream, request: &Request, state: &ApiState) -> io::Result<()> {
    let input = query_param(request, "topics")
        .map(percent_decode)
        .unwrap_or_default();
    let Some(mut topics) = topics(&input) else {
        return json_error(
            stream,
            400,
            "invalid event topics",
            request.header("Origin"),
        );
    };
    stream.set_write_timeout(Some(Duration::from_secs(5)))?;
    match send_events(&mut stream, &mut topics, state) {
        Err(error)
            if matches!(
                error.kind(),
                io::ErrorKind::BrokenPipe | io::ErrorKind::ConnectionReset
            ) =>
        {
            Ok(())
        }
        result => result,
    }
}

fn send_events(
    stream: &mut TcpStream,
    topics: &mut [Topic<'_>],
    state: &ApiState,
) -> io::Result<()> {
    stream.write_all(
        b"HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\n\
          Cache-Control: no-store, no-transform\r\nX-Accel-Buffering: no\r\n\
          X-Content-Type-Options: nosniff\r\nConnection: close\r\n\r\nretry: 3000\n\n",
    )?;
    loop {
        stream.set_nonblocking(true)?;
        let closed = matches!(stream.peek(&mut [0]), Ok(0));
        stream.set_nonblocking(false)?;
        if closed {
            return Ok(());
        }
        let now = Instant::now();
        for topic in topics.iter_mut().filter(|topic| topic.due <= now) {
            let value = match rest::snapshot(state, topic.operation, topic.parameter.as_deref()) {
                Some(Ok(data)) => json!({"path": topic.path, "data": data}),
                Some(Err(error)) => json!({"path": topic.path, "error": error}),
                None => continue,
            };
            write!(stream, "data: {value}\n\n")?;
            topic.due = Instant::now() + topic.interval;
        }
        let wait = topics
            .iter()
            .map(|topic| topic.due.saturating_duration_since(Instant::now()))
            .min()
            .unwrap_or_default();
        std::thread::sleep(wait.min(Duration::from_secs(1)));
    }
}
