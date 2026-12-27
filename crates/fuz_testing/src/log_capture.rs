//! Capturing the `tracing` events a test triggers, to assert on what was
//! logged.

use std::collections::HashMap;
use std::fmt;
use std::sync::{Arc, Mutex, OnceLock, PoisonError};
use std::thread::ThreadId;

use tracing::field::{Field, Visit};
use tracing::span::{Attributes, Id, Record};
use tracing::subscriber::DefaultGuard;
use tracing::{Dispatch, Event, Level, Metadata, Subscriber};

/// One captured `tracing` event: its level, target, message, fields, and the
/// spans it was logged in.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CapturedEvent {
    /// The event's level.
    pub level: Level,
    /// The event's target (the module path, unless the call set one).
    pub target: String,
    /// The event's message, formatted.
    pub message: String,
    /// The event's other fields in call order: a `&str` value as written, any
    /// other value as its `Debug` (a `%value` field renders its `Display`).
    pub fields: Vec<(&'static str, String)>,
    /// The spans around the event, outermost first, each with the fields it
    /// held when the event was logged.
    pub spans: Vec<CapturedSpan>,
}

impl CapturedEvent {
    /// The value of field `name`, if the event carries it. A field of a span
    /// around it is [`CapturedSpan::field`]'s.
    #[must_use]
    pub fn field(&self, name: &str) -> Option<&str> {
        field_value(&self.fields, name)
    }

    /// The innermost span named `name` around the event.
    #[must_use]
    pub fn span(&self, name: &str) -> Option<&CapturedSpan> {
        self.spans.iter().rev().find(|span| span.name == name)
    }
}

/// A span around a [`CapturedEvent`]: its name and fields.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CapturedSpan {
    /// The span's name.
    pub name: &'static str,
    /// The fields that have a value, rendered as [`CapturedEvent::fields`]
    /// are. One recorded after the span opened replaces its earlier value.
    pub fields: Vec<(&'static str, String)>,
}

impl CapturedSpan {
    /// The value of field `name`, if the span has one.
    #[must_use]
    pub fn field(&self, name: &str) -> Option<&str> {
        field_value(&self.fields, name)
    }
}

fn field_value<'a>(fields: &'a [(&'static str, String)], name: &str) -> Option<&'a str> {
    fields
        .iter()
        .find(|(field, _)| *field == name)
        .map(|(_, value)| value.as_str())
}

/// `LEVEL span{key=value …}: target: message key=value …` — close to
/// `tracing_subscriber`'s `fmt` line without the time, but a `&str` field is
/// unquoted.
impl fmt::Display for CapturedEvent {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{} ", self.level)?;
        for span in &self.spans {
            let fields: Vec<String> = span
                .fields
                .iter()
                .map(|(name, value)| format!("{name}={value}"))
                .collect();
            write!(f, "{}{{{}}}: ", span.name, fields.join(" "))?;
        }
        write!(f, "{}: {}", self.target, self.message)?;
        for (name, value) in &self.fields {
            write!(f, " {name}={value}")?;
        }
        Ok(())
    }
}

type Events = Arc<Mutex<Vec<CapturedEvent>>>;

/// A second registered subscriber, never any thread's default.
///
/// `tracing` caches whether anything wants a callsite when the callsite is
/// first reached. While one subscriber is registered it asks only the reaching
/// thread's, so another thread of the test binary that got there first would
/// cache "nobody" and a running capture would miss its own thread's event.
/// With two it asks every registered one.
static SECOND_SUBSCRIBER: OnceLock<Dispatch> = OnceLock::new();

/// The `tracing` events at `INFO` and above logged on this thread while it
/// lives.
///
/// [`LogCapture::start`] installs a subscriber as the thread's default
/// (`tracing::subscriber::set_default`), and dropping the capture restores
/// the one before. It is thread-scoped: an event logged on another thread —
/// a task a multi-threaded runtime runs elsewhere, a `spawn_blocking` — is
/// not captured, while a task spawned onto a current-thread runtime (the
/// `#[tokio::test]` default) runs on this thread and is. An event carries the
/// spans around it ([`CapturedEvent::spans`]). `DEBUG` and `TRACE` events and
/// spans are left out, as `tracing_subscriber::fmt()` leaves them out by
/// default, so a dependency's chatter doesn't fill the capture.
/// `tracing::Span::current()` names no span under a capture, so a task that
/// takes its span from there logs outside it.
///
/// ```
/// let log = fuz_testing::LogCapture::start();
/// tracing::warn!(origin = "http://localhost:*", "the expected text");
/// let warnings = log.at(tracing::Level::WARN);
/// assert_eq!(warnings.len(), 1, "{warnings:#?}");
/// assert_eq!(warnings[0].message, "the expected text");
/// assert_eq!(warnings[0].field("origin"), Some("http://localhost:*"));
/// ```
#[derive(Debug)]
pub struct LogCapture {
    events: Events,
    _guard: DefaultGuard,
}

impl LogCapture {
    /// Start capturing this thread's events, until the capture drops.
    #[must_use]
    pub fn start() -> Self {
        SECOND_SUBSCRIBER.get_or_init(|| {
            Dispatch::new(CaptureSubscriber {
                events: Events::default(),
                spans: Mutex::default(),
            })
        });
        let events = Events::default();
        let guard = tracing::subscriber::set_default(CaptureSubscriber {
            events: Arc::clone(&events),
            spans: Mutex::default(),
        });
        Self {
            events,
            _guard: guard,
        }
    }

    /// Every event captured so far, in the order logged.
    #[must_use]
    pub fn events(&self) -> Vec<CapturedEvent> {
        self.lock().clone()
    }

    /// The events captured so far at exactly `level`, in the order logged.
    #[must_use]
    pub fn at(&self, level: Level) -> Vec<CapturedEvent> {
        self.lock()
            .iter()
            .filter(|event| event.level == level)
            .cloned()
            .collect()
    }

    /// The events at exactly `level`, then forget every event captured so
    /// far, whatever its level — for a test that logs in steps and asserts
    /// on each step's events alone.
    #[must_use]
    pub fn take_at(&self, level: Level) -> Vec<CapturedEvent> {
        std::mem::take(&mut *self.lock())
            .into_iter()
            .filter(|event| event.level == level)
            .collect()
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, Vec<CapturedEvent>> {
        self.events.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

/// The subscriber a [`LogCapture`] installs.
struct CaptureSubscriber {
    events: Events,
    spans: Mutex<Spans>,
}

/// Every span opened under one subscriber, kept until it drops: a capture is
/// as short as its test.
#[derive(Default)]
struct Spans {
    opened: HashMap<u64, OpenedSpan>,
    /// The spans entered and not yet exited, in entry order, each with the
    /// thread it was entered on: a span can be entered on a thread whose
    /// default subscriber this isn't.
    entered: Vec<(ThreadId, u64)>,
}

struct OpenedSpan {
    metadata: &'static Metadata<'static>,
    parent: Option<u64>,
    fields: Vec<(&'static str, String)>,
}

impl Spans {
    /// The span this thread is in.
    fn current(&self) -> Option<u64> {
        let thread = std::thread::current().id();
        self.entered
            .iter()
            .rev()
            .find(|(entered_on, _)| *entered_on == thread)
            .map(|(_, id)| *id)
    }

    /// The span a new span or event is in: its explicit parent, the current
    /// span when it names none, or no span for a root.
    fn parent(&self, explicit: Option<&Id>, is_contextual: bool) -> Option<u64> {
        if is_contextual {
            self.current()
        } else {
            explicit.map(Id::into_u64)
        }
    }

    /// `innermost` and the spans around it, outermost first.
    fn scope(&self, innermost: Option<u64>) -> Vec<CapturedSpan> {
        let mut spans: Vec<CapturedSpan> =
            std::iter::successors(innermost.and_then(|id| self.opened.get(&id)), |span| {
                span.parent.and_then(|id| self.opened.get(&id))
            })
            .map(|span| CapturedSpan {
                name: span.metadata.name(),
                fields: span.fields.clone(),
            })
            .collect();
        spans.reverse();
        spans
    }
}

impl CaptureSubscriber {
    fn spans(&self) -> std::sync::MutexGuard<'_, Spans> {
        self.spans.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

impl Subscriber for CaptureSubscriber {
    fn enabled(&self, metadata: &Metadata<'_>) -> bool {
        *metadata.level() <= Level::INFO
    }

    fn max_level_hint(&self) -> Option<tracing::level_filters::LevelFilter> {
        Some(tracing::level_filters::LevelFilter::INFO)
    }

    fn new_span(&self, span: &Attributes<'_>) -> Id {
        let mut visitor = CaptureVisitor::default();
        span.record(&mut visitor);
        let mut spans = self.spans();
        // ids start at 1: zero isn't one
        let id = spans.opened.len() as u64 + 1;
        let parent = spans.parent(span.parent(), span.is_contextual());
        spans.opened.insert(
            id,
            OpenedSpan {
                metadata: span.metadata(),
                parent,
                fields: visitor.fields,
            },
        );
        Id::from_u64(id)
    }

    fn record(&self, span: &Id, values: &Record<'_>) {
        let mut visitor = CaptureVisitor::default();
        values.record(&mut visitor);
        if let Some(span) = self.spans().opened.get_mut(&span.into_u64()) {
            for (name, value) in visitor.fields {
                span.fields.retain(|(field, _)| *field != name);
                span.fields.push((name, value));
            }
        }
    }

    fn record_follows_from(&self, _span: &Id, _follows: &Id) {}

    fn event(&self, event: &Event<'_>) {
        let metadata = event.metadata();
        let mut visitor = CaptureVisitor::default();
        event.record(&mut visitor);
        let spans = {
            let spans = self.spans();
            spans.scope(spans.parent(event.parent(), event.is_contextual()))
        };
        let captured = CapturedEvent {
            level: *metadata.level(),
            target: metadata.target().to_owned(),
            message: visitor.message,
            fields: visitor.fields,
            spans,
        };
        self.events
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .push(captured);
    }

    fn enter(&self, span: &Id) {
        let entered = (std::thread::current().id(), span.into_u64());
        self.spans().entered.push(entered);
    }

    fn exit(&self, span: &Id) {
        let exited = (std::thread::current().id(), span.into_u64());
        let mut spans = self.spans();
        if let Some(index) = spans.entered.iter().rposition(|entered| *entered == exited) {
            spans.entered.remove(index);
        }
    }
}

#[derive(Default)]
struct CaptureVisitor {
    message: String,
    fields: Vec<(&'static str, String)>,
}

impl Visit for CaptureVisitor {
    fn record_str(&mut self, field: &Field, value: &str) {
        if field.name() == "message" {
            value.clone_into(&mut self.message);
        } else {
            self.fields.push((field.name(), value.to_owned()));
        }
    }

    fn record_debug(&mut self, field: &Field, value: &dyn fmt::Debug) {
        if field.name() == "message" {
            self.message = format!("{value:?}");
        } else {
            self.fields.push((field.name(), format!("{value:?}")));
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn captures_level_target_message_and_fields() {
        let log = LogCapture::start();
        let origin = "http://localhost:*";
        tracing::warn!(origin, count = 2, reason = %"a display", "one {}", "warning");
        tracing::info!(target: "elsewhere", "an info");
        tracing::debug!("left out");
        let events = log.events();
        assert_eq!(events.len(), 2, "{events:#?}");
        assert_eq!(events[0].level, Level::WARN);
        assert_eq!(events[0].message, "one warning");
        assert_eq!(events[0].field("origin"), Some(origin));
        assert_eq!(events[0].field("count"), Some("2"));
        assert_eq!(events[0].field("reason"), Some("a display"));
        assert_eq!(events[0].field("absent"), None);
        assert_eq!(
            events[0].to_string(),
            format!(
                "WARN {}: one warning origin=http://localhost:* count=2 reason=a display",
                module_path!()
            )
        );
        assert_eq!(events[1].target, "elsewhere");
        assert_eq!(log.at(Level::INFO).len(), 1);
    }

    #[test]
    fn captures_the_spans_around_an_event() {
        let log = LogCapture::start();
        let outer = tracing::info_span!("outer", kind = "request", id = tracing::field::Empty);
        let inner = outer.in_scope(|| tracing::info_span!("inner", id = 7));
        let debug = tracing::debug_span!("left_out");
        inner.in_scope(|| {
            debug.in_scope(|| tracing::warn!("in both"));
        });
        outer.record("id", 1);
        outer.record("kind", "recorded");
        // entered alone, `inner` keeps the span it was opened in
        inner.in_scope(|| tracing::warn!("after the record"));
        inner.in_scope(|| tracing::warn!(parent: None, "a root"));
        tracing::warn!(parent: &outer, "a named parent");
        tracing::warn!("outside");

        let lines: Vec<String> = log.events().iter().map(ToString::to_string).collect();
        let target = module_path!();
        assert_eq!(
            lines,
            [
                format!("WARN outer{{kind=request}}: inner{{id=7}}: {target}: in both"),
                format!(
                    "WARN outer{{id=1 kind=recorded}}: inner{{id=7}}: {target}: after the record"
                ),
                format!("WARN {target}: a root"),
                format!("WARN outer{{id=1 kind=recorded}}: {target}: a named parent"),
                format!("WARN {target}: outside"),
            ]
        );
        let events = log.events();
        assert_eq!(events[0].span("inner").unwrap().field("id"), Some("7"));
        assert_eq!(events[0].span("outer").unwrap().field("id"), None);
        assert_eq!(events[0].span("left_out"), None);
        assert_eq!(
            events[0].field("id"),
            None,
            "a span's field isn't the event's"
        );
    }

    #[test]
    fn take_at_forgets_every_level() {
        let log = LogCapture::start();
        tracing::warn!("first");
        tracing::error!("second");
        let warnings = log.take_at(Level::WARN);
        assert_eq!(warnings.len(), 1);
        assert!(log.events().is_empty());
        tracing::error!("third");
        let errors = log.at(Level::ERROR);
        assert_eq!(errors.len(), 1);
        assert_eq!(errors[0].message, "third");
    }

    #[test]
    fn the_capture_ends_at_its_drop() {
        let outer = LogCapture::start();
        {
            let inner = LogCapture::start();
            tracing::warn!("inner");
            assert_eq!(inner.events().len(), 1);
        }
        tracing::warn!("outer");
        let events = outer.events();
        assert_eq!(events.len(), 1, "{events:#?}");
        assert_eq!(events[0].message, "outer");
    }

    #[test]
    fn another_thread_is_not_captured() {
        let log = LogCapture::start();
        std::thread::spawn(|| tracing::warn!("elsewhere"))
            .join()
            .unwrap();
        assert!(log.events().is_empty());
    }

    /// Another thread, with no subscriber of its own, reaches a callsite
    /// first: the capture still sees this thread's event there.
    #[test]
    fn captures_a_callsite_another_thread_reached_first() {
        fn warn_once() {
            tracing::warn!("from one callsite");
        }
        let log = LogCapture::start();
        std::thread::spawn(warn_once).join().unwrap();
        assert_eq!(log.events(), []);
        warn_once();
        assert_eq!(log.at(Level::WARN).len(), 1);
    }
}
