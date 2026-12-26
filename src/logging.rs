//! The log of the core: what it prints for OpenClash and what `/logs` streams.

use parking_lot::Mutex;
use std::fmt::{self, Debug, Write as _};
use std::sync::{LazyLock, OnceLock};
use tokio::sync::broadcast::{self, error::RecvError};
use tracing::field::{Field, Visit};
use tracing::{Event, Level, Subscriber};
use tracing_subscriber::filter::{LevelFilter, Targets};
use tracing_subscriber::fmt::format::Writer;
use tracing_subscriber::fmt::{FmtContext, FormatEvent, FormatFields};
use tracing_subscriber::layer::{Context, SubscriberExt};
use tracing_subscriber::registry::LookupSpan;
use tracing_subscriber::util::SubscriberInitExt;
use tracing_subscriber::{reload, Layer, Registry};

type Filter = reload::Handle<Targets, Registry>;

/// The filter of what is printed, which follows `log-level`.
static PRINTED: OnceLock<Filter> = OnceLock::new();
/// The filter of what is streamed, which follows the readers.
static STREAMED: OnceLock<Filter> = OnceLock::new();
/// The level each reader asked for.
static READERS: Mutex<Vec<LevelFilter>> = Mutex::new(Vec::new());
/// mihomo compat: hub/route/server.go getLogs lets a reader fall 1024 messages
/// behind before it misses some.
static STREAM: LazyLock<broadcast::Sender<Message>> = LazyLock::new(|| broadcast::channel(1024).0);

/// Start logging at the `log-level` of the config. `RUST_LOG` wins over it.
pub fn init(level: &str) {
    let filter = std::env::var("RUST_LOG")
        .ok()
        .and_then(|directives| directives.parse().ok());
    subscriber(filter.unwrap_or_else(|| printed_at(level))).init();
}

/// Print at another `log-level` from now on.
pub fn set_level(level: &str) {
    if let Some(filter) = PRINTED.get() {
        let _ = filter.modify(|filter| *filter = printed_at(level));
    }
}

/// mihomo compat: log/level.go LogLevelMapping.
pub fn parse_level(name: &str) -> Option<LevelFilter> {
    Some(match name {
        "debug" => LevelFilter::DEBUG,
        "info" => LevelFilter::INFO,
        "warning" => LevelFilter::WARN,
        "error" => LevelFilter::ERROR,
        "silent" => LevelFilter::OFF,
        _ => return None,
    })
}

fn printed_at(level: &str) -> Targets {
    own_messages(parse_level(level).unwrap_or(LevelFilter::INFO))
}

/// mihomo compat: the log holds what the core itself has to say, nothing of the
/// libraries it uses.
fn own_messages(level: LevelFilter) -> Targets {
    Targets::new().with_target(env!("CARGO_CRATE_NAME"), level)
}

/// mihomo compat: log/log.go — `log-level` decides what is printed, never what
/// `/logs` streams, so the two have a filter each.
fn subscriber(printed: Targets) -> impl Subscriber + SubscriberInitExt {
    let (printed, print_filter) = reload::Layer::new(printed);
    let (streamed, stream_filter) = reload::Layer::new(own_messages(LevelFilter::OFF));
    let _ = PRINTED.set(print_filter);
    let _ = STREAMED.set(stream_filter);

    let print = tracing_subscriber::fmt::layer()
        .with_ansi(false)
        .event_format(Logrus);
    // Not `and_then`, which has the level of one filter limit both.
    tracing_subscriber::registry().with(vec![
        print.with_filter(printed).boxed(),
        Broadcast.with_filter(streamed).boxed(),
    ])
}

/// The output of mihomo's logger, which OpenClash parses:
/// `time="2026-04-06T14:29:34+08:00" level=info msg="..."`
struct Logrus;

impl<S, N> FormatEvent<S, N> for Logrus
where
    S: Subscriber + for<'a> LookupSpan<'a>,
    N: for<'a> FormatFields<'a> + 'static,
{
    fn format_event(
        &self,
        _ctx: &FmtContext<'_, S, N>,
        mut writer: Writer<'_>,
        event: &Event<'_>,
    ) -> fmt::Result {
        let message = Message::from(event);
        writeln!(writer, "{}", line(message.level_name(), &message.text))
    }
}

fn line(level: &str, text: &str) -> String {
    let time = chrono::Local::now().format("%+");
    format!("time=\"{time}\" level={level} msg=\"{}\"", escaped(text))
}

/// Print what is wrong with the config, whatever its `log-level`. OpenClash
/// shows the last line of the level `error` or `fatal` as the reason why the
/// core did not start.
///
/// mihomo compat: log.Fatalln, and log.Errorln before there is a config.
pub fn report(level: &str, text: &str) {
    println!("{}", line(level, text));
}

/// mihomo compat: logrus escapes quoted values. A bare `"`, `\` or newline in a
/// proxy name or an error would break the line for OpenClash.
fn escaped(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    for c in text.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            _ => out.push(c),
        }
    }
    out
}

/// Hands the messages to the readers.
struct Broadcast;

impl<S: Subscriber> Layer<S> for Broadcast {
    fn on_event(&self, event: &Event<'_>, _ctx: Context<'_, S>) {
        let _ = STREAM.send(Message::from(event));
    }
}

#[derive(Clone)]
pub struct Message {
    pub level: Level,
    pub text: String,
}

impl Message {
    pub fn level_name(&self) -> &'static str {
        match self.level {
            Level::ERROR => "error",
            Level::WARN => "warning",
            Level::INFO => "info",
            Level::DEBUG => "debug",
            Level::TRACE => "trace",
        }
    }
}

impl From<&Event<'_>> for Message {
    fn from(event: &Event<'_>) -> Self {
        let mut message = Self {
            level: *event.metadata().level(),
            text: String::new(),
        };
        event.record(&mut message);
        message
    }
}

impl Visit for Message {
    fn record_debug(&mut self, field: &Field, value: &dyn Debug) {
        let _ = match field.name() {
            "message" => write!(self.text, "{value:?}"),
            name => write!(self.text, " {name}={value:?}"),
        };
    }

    fn record_str(&mut self, field: &Field, value: &str) {
        self.record_debug(field, &format_args!("{value}"));
    }
}

/// Someone who reads the log. Only what the readers there are want is streamed,
/// so messages nobody sees cost nothing.
pub struct Reader {
    level: LevelFilter,
    messages: broadcast::Receiver<Message>,
}

impl Reader {
    pub fn new(level: LevelFilter) -> Self {
        let messages = STREAM.subscribe();
        change_readers(|levels| levels.push(level));
        Self { level, messages }
    }

    pub async fn next(&mut self) -> Option<Message> {
        loop {
            match self.messages.recv().await {
                Ok(message) if message.level <= self.level => return Some(message),
                Ok(_) | Err(RecvError::Lagged(_)) => {}
                Err(RecvError::Closed) => return None,
            }
        }
    }
}

impl Drop for Reader {
    fn drop(&mut self) {
        change_readers(|levels| {
            if let Some(i) = levels.iter().position(|level| *level == self.level) {
                levels.swap_remove(i);
            }
        });
    }
}

fn change_readers(change: impl FnOnce(&mut Vec<LevelFilter>)) {
    let mut levels = READERS.lock();
    change(&mut levels);
    let wanted = levels.iter().max().copied().unwrap_or(LevelFilter::OFF);
    if let Some(filter) = STREAMED.get() {
        let _ = filter.modify(|filter| *filter = own_messages(wanted));
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tracing::{debug, info};

    // The only test that may call `subscriber`: the filters it creates are global.
    #[tokio::test]
    async fn readers_get_what_log_level_keeps_from_being_printed() {
        let _logging = tracing::subscriber::set_default(subscriber(printed_at("silent")));
        info!("nobody reads yet");

        let mut reader = Reader::new(LevelFilter::INFO);
        debug!("not asked for");
        info!(target: "h2", "not from the core");
        info!("hello");
        let message = reader.next().await.unwrap();
        assert_eq!(
            (message.level_name(), message.text.as_str()),
            ("info", "hello")
        );

        // A second reader who wants more changes nothing for the first.
        let mut curious = Reader::new(LevelFilter::DEBUG);
        debug!("details");
        info!("more");
        assert_eq!(curious.next().await.unwrap().text, "details");
        assert_eq!(reader.next().await.unwrap().text, "more");

        drop(curious);
        assert!(!tracing::enabled!(Level::DEBUG));
        drop(reader);
        assert!(!tracing::enabled!(Level::ERROR));

        // Printing needs no reader.
        set_level("info");
        assert!(tracing::enabled!(Level::INFO));
        assert!(!tracing::enabled!(Level::DEBUG));
    }

    #[test]
    fn printed_messages_are_escaped() {
        assert_eq!(
            escaped("proxy \"A\\B\"\nline2\r"),
            "proxy \\\"A\\\\B\\\"\\nline2\\r"
        );
    }
}
