//! A small backtracking matcher for the regular-expression subset
//! node-semver's grammar is written in.
//!
//! The range pipeline is node-semver's own: a series of regex replacements
//! over the range text, each one's output the next one's input. Transcribing
//! those regexes and running them with JS's matching rules (leftmost match,
//! greedy quantifiers, ordered alternation, unmatched groups absent) keeps
//! every quirk of the pipeline, where a hand-written parser would have to
//! rediscover each one. The patterns are built in `re` from the same
//! fragments node-semver's `internal/re.js` uses.
//!
//! The subset: literals, `\s` (JS whitespace, restricted to ASCII — input is
//! ASCII by the time it gets here), `\d`, escaped punctuation, bracket
//! classes with ranges, capturing and `(?:…)` groups, `|`, the greedy
//! quantifiers `*` `+` `?` `{m,n}`, and the anchors `^` `$`. Anything else
//! is a construction error, caught by a unit test that compiles every
//! pattern.
//!
//! The JS rules hold as far as this grammar exercises them. One is left
//! out: JS resets the captures inside a quantified group at each iteration,
//! and here a capture keeps its last successful span. No pattern in `re`
//! has a capture inside a `*`, `+`, or `{m,n}` with `n > 1`, so the two
//! never differ on it.

/// Bytes a class or literal matches (ASCII only).
#[derive(Debug, Clone, Copy)]
struct ByteSet(u128);

impl ByteSet {
    const fn single(b: u8) -> Self {
        if b < 128 { Self(1 << b) } else { Self(0) }
    }

    const fn range(lo: u8, hi: u8) -> Self {
        let mut bits = 0u128;
        let mut b = lo;
        while b <= hi && b < 128 {
            bits |= 1 << b;
            b += 1;
        }
        Self(bits)
    }

    const fn union(self, other: Self) -> Self {
        Self(self.0 | other.0)
    }

    const fn contains(self, b: u8) -> bool {
        b < 128 && self.0 & (1 << b) != 0
    }
}

/// JS `\s` over ASCII: tab, line feed, vertical tab, form feed, carriage
/// return, space.
const WHITESPACE: ByteSet = ByteSet::range(0x09, 0x0d).union(ByteSet::single(b' '));
const DIGITS: ByteSet = ByteSet::range(b'0', b'9');

/// Whether `b` is JS whitespace (ASCII only).
pub(super) const fn is_js_space(b: u8) -> bool {
    WHITESPACE.contains(b)
}

#[derive(Debug)]
enum Node {
    Set(ByteSet),
    Seq(Vec<Self>),
    Alt(Vec<Self>),
    Repeat {
        node: Box<Self>,
        min: usize,
        max: Option<usize>,
    },
    Group {
        index: Option<usize>,
        node: Box<Self>,
    },
    Start,
    End,
}

type Spans = Vec<Option<(usize, usize)>>;

/// A compiled pattern.
#[derive(Debug)]
pub(super) struct Pattern {
    node: Node,
    groups: usize,
}

/// One match: group 0 is the whole match.
#[derive(Debug)]
pub(super) struct Captures<'a> {
    text: &'a str,
    spans: Spans,
}

impl<'a> Captures<'a> {
    /// Group `i`'s text, `None` when it took no part in the match (JS's
    /// `undefined`).
    pub(super) fn get(&self, i: usize) -> Option<&'a str> {
        self.spans
            .get(i)
            .copied()
            .flatten()
            .map(|(a, b)| &self.text[a..b])
    }

    /// Group `i`'s text, or `""` (a `$n` in a JS replacement string).
    pub(super) fn str(&self, i: usize) -> &'a str {
        self.get(i).unwrap_or("")
    }

    fn whole(&self) -> (usize, usize) {
        self.spans[0].unwrap_or((0, 0))
    }
}

impl Pattern {
    /// Compile `source`.
    pub(super) fn new(source: &str) -> Result<Self, String> {
        let mut parser = Parser {
            src: source.as_bytes(),
            pos: 0,
            groups: 1,
        };
        let node = parser.alternation()?;
        if parser.pos != parser.src.len() {
            return Err(format!("unexpected {:?} at {}", parser.peek(), parser.pos));
        }
        Ok(Self {
            node,
            groups: parser.groups,
        })
    }

    /// The leftmost match at or after `start`.
    fn find_from<'a>(&self, text: &'a str, start: usize) -> Option<Captures<'a>> {
        let bytes = text.as_bytes();
        for at in start..=bytes.len() {
            let mut spans: Spans = vec![None; self.groups];
            let mut end = None;
            if match_node(&self.node, bytes, at, &mut spans, &mut |p, _| {
                end = Some(p);
                true
            }) {
                spans[0] = end.map(|e| (at, e));
                return Some(Captures { text, spans });
            }
        }
        None
    }

    /// JS `regex.exec(text)` (no `g` flag).
    pub(super) fn captures<'a>(&self, text: &'a str) -> Option<Captures<'a>> {
        self.find_from(text, 0)
    }

    pub(super) fn is_match(&self, text: &str) -> bool {
        self.find_from(text, 0).is_some()
    }

    /// JS `text.replace(regex, fn)` without the `g` flag: the first match
    /// only.
    pub(super) fn replace_first<E>(
        &self,
        text: &str,
        mut f: impl FnMut(&Captures<'_>) -> Result<String, E>,
    ) -> Result<String, E> {
        let Some(caps) = self.find_from(text, 0) else {
            return Ok(text.to_string());
        };
        let (a, b) = caps.whole();
        let mut out = String::with_capacity(text.len());
        out.push_str(&text[..a]);
        out.push_str(&f(&caps)?);
        out.push_str(&text[b..]);
        Ok(out)
    }

    /// JS `text.replace(regex, fn)` with the `g` flag: every match, left to
    /// right; an empty match steps one byte on.
    pub(super) fn replace_all(
        &self,
        text: &str,
        mut f: impl FnMut(&Captures<'_>) -> String,
    ) -> String {
        let mut out = String::with_capacity(text.len());
        let mut copied = 0;
        let mut search = 0;
        while search <= text.len() {
            let Some(caps) = self.find_from(text, search) else {
                break;
            };
            let (a, b) = caps.whole();
            out.push_str(&text[copied..a]);
            out.push_str(&f(&caps));
            copied = b;
            search = if b == a { b + 1 } else { b };
        }
        if copied < text.len() {
            out.push_str(&text[copied..]);
        }
        out
    }
}

/// Match `node` at `pos`, then the continuation `k`; backtracks into `node`
/// when `k` fails.
fn match_node(
    node: &Node,
    s: &[u8],
    pos: usize,
    spans: &mut Spans,
    k: &mut dyn FnMut(usize, &mut Spans) -> bool,
) -> bool {
    match node {
        Node::Set(set) => pos < s.len() && set.contains(s[pos]) && k(pos + 1, spans),
        Node::Start => pos == 0 && k(pos, spans),
        Node::End => pos == s.len() && k(pos, spans),
        Node::Seq(nodes) => match_seq(nodes, s, pos, spans, k),
        Node::Alt(alts) => alts.iter().any(|alt| match_node(alt, s, pos, spans, k)),
        Node::Group { index: None, node } => match_node(node, s, pos, spans, k),
        Node::Group {
            index: Some(i),
            node,
        } => {
            let i = *i;
            match_node(node, s, pos, spans, &mut |end, spans: &mut Spans| {
                let old = spans[i];
                spans[i] = Some((pos, end));
                if k(end, spans) {
                    return true;
                }
                spans[i] = old;
                false
            })
        }
        Node::Repeat { node, min, max } => match_repeat(node, *min, *max, 0, s, pos, spans, k),
    }
}

fn match_seq(
    nodes: &[Node],
    s: &[u8],
    pos: usize,
    spans: &mut Spans,
    k: &mut dyn FnMut(usize, &mut Spans) -> bool,
) -> bool {
    match nodes.split_first() {
        None => k(pos, spans),
        Some((first, rest)) => match_node(first, s, pos, spans, &mut |p, spans: &mut Spans| {
            match_seq(rest, s, p, spans, k)
        }),
    }
}

#[expect(
    clippy::too_many_arguments,
    reason = "the recursion carries the quantifier's state"
)]
fn match_repeat(
    node: &Node,
    min: usize,
    max: Option<usize>,
    count: usize,
    s: &[u8],
    pos: usize,
    spans: &mut Spans,
    k: &mut dyn FnMut(usize, &mut Spans) -> bool,
) -> bool {
    // Greedy: one more iteration first, then stop. An iteration that matches
    // empty once the minimum is met is rejected, as JS does.
    if max.is_none_or(|m| count < m)
        && match_node(node, s, pos, spans, &mut |p, spans: &mut Spans| {
            if p == pos && count >= min {
                return false;
            }
            match_repeat(node, min, max, count + 1, s, p, spans, k)
        })
    {
        return true;
    }
    count >= min && k(pos, spans)
}

struct Parser<'a> {
    src: &'a [u8],
    pos: usize,
    groups: usize,
}

impl Parser<'_> {
    fn peek(&self) -> Option<u8> {
        self.src.get(self.pos).copied()
    }

    fn eat(&mut self, b: u8) -> bool {
        if self.peek() == Some(b) {
            self.pos += 1;
            true
        } else {
            false
        }
    }

    fn alternation(&mut self) -> Result<Node, String> {
        let mut alts = vec![self.sequence()?];
        while self.eat(b'|') {
            alts.push(self.sequence()?);
        }
        Ok(if alts.len() == 1 {
            alts.remove(0)
        } else {
            Node::Alt(alts)
        })
    }

    fn sequence(&mut self) -> Result<Node, String> {
        let mut items = Vec::new();
        while let Some(b) = self.peek() {
            if b == b'|' || b == b')' {
                break;
            }
            let atom = self.atom()?;
            items.push(self.quantified(atom)?);
        }
        Ok(Node::Seq(items))
    }

    fn atom(&mut self) -> Result<Node, String> {
        let Some(b) = self.peek() else {
            return Err("unexpected end".to_string());
        };
        self.pos += 1;
        match b {
            b'^' => Ok(Node::Start),
            b'$' => Ok(Node::End),
            b'(' => {
                let index = if self.src[self.pos..].starts_with(b"?:") {
                    self.pos += 2;
                    None
                } else {
                    let i = self.groups;
                    self.groups += 1;
                    Some(i)
                };
                let node = self.alternation()?;
                if !self.eat(b')') {
                    return Err(format!("unclosed group at {}", self.pos));
                }
                Ok(Node::Group {
                    index,
                    node: Box::new(node),
                })
            }
            b'[' => self.class(),
            b'\\' => Ok(Node::Set(self.escape()?)),
            b'.' | b'*' | b'+' | b'?' | b'{' | b')' | b']' | b'}' => {
                Err(format!("unsupported {:?} at {}", b as char, self.pos - 1))
            }
            _ => Ok(Node::Set(ByteSet::single(b))),
        }
    }

    fn escape(&mut self) -> Result<ByteSet, String> {
        let Some(b) = self.peek() else {
            return Err("trailing backslash".to_string());
        };
        self.pos += 1;
        Ok(match b {
            b's' => WHITESPACE,
            b'd' => DIGITS,
            b if b.is_ascii_alphanumeric() => {
                return Err(format!("unsupported escape \\{}", b as char));
            }
            b => ByteSet::single(b),
        })
    }

    fn class(&mut self) -> Result<Node, String> {
        let mut set = ByteSet(0);
        loop {
            let Some(b) = self.peek() else {
                return Err("unclosed class".to_string());
            };
            self.pos += 1;
            match b {
                b']' => return Ok(Node::Set(set)),
                b'^' if set.0 == 0 => return Err("negated classes are unsupported".to_string()),
                b'\\' => set = set.union(self.escape()?),
                lo => {
                    if self.peek() == Some(b'-')
                        && self.src.get(self.pos + 1).is_some_and(|&c| c != b']')
                    {
                        let hi = self.src[self.pos + 1];
                        self.pos += 2;
                        set = set.union(ByteSet::range(lo, hi));
                    } else {
                        set = set.union(ByteSet::single(lo));
                    }
                }
            }
        }
    }

    fn quantified(&mut self, atom: Node) -> Result<Node, String> {
        let (min, max) = match self.peek() {
            Some(b'*') => (0, None),
            Some(b'+') => (1, None),
            Some(b'?') => (0, Some(1)),
            Some(b'{') => {
                self.pos += 1;
                let min = self.number()?;
                let max = if self.eat(b',') {
                    Some(self.number()?)
                } else {
                    Some(min)
                };
                if self.peek() != Some(b'}') {
                    return Err(format!("bad quantifier at {}", self.pos));
                }
                (min, max)
            }
            _ => return Ok(atom),
        };
        self.pos += 1;
        if matches!(self.peek(), Some(b'?' | b'*' | b'+' | b'{')) {
            return Err(format!("unsupported quantifier at {}", self.pos));
        }
        Ok(Node::Repeat {
            node: Box::new(atom),
            min,
            max,
        })
    }

    fn number(&mut self) -> Result<usize, String> {
        let start = self.pos;
        while self.peek().is_some_and(|b| b.is_ascii_digit()) {
            self.pos += 1;
        }
        std::str::from_utf8(&self.src[start..self.pos])
            .ok()
            .and_then(|n| n.parse().ok())
            .ok_or_else(|| format!("bad number at {start}"))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn caps(pattern: &str, text: &str) -> Option<Vec<Option<String>>> {
        let p = Pattern::new(pattern).unwrap();
        p.captures(text).map(|c| {
            (0..p.groups)
                .map(|i| c.get(i).map(str::to_string))
                .collect()
        })
    }

    #[test]
    fn js_matching_rules() {
        // Leftmost, then greedy.
        assert_eq!(caps("a+", "baaa").unwrap()[0].as_deref(), Some("aaa"));
        // Ordered alternation: the first branch that lets the rest match.
        assert_eq!(caps("^(a|ab)c$", "abc").unwrap()[1].as_deref(), Some("ab"));
        assert_eq!(caps("(a|ab)", "abc").unwrap()[1].as_deref(), Some("a"));
        // An optional group that took no part is absent, not empty.
        assert_eq!(caps("^x(y)?$", "x").unwrap()[1], None);
        // Backtracking restores a group's span.
        assert_eq!(caps("^(a)?a$", "a").unwrap()[1], None);
        assert_eq!(caps("^\\d{1,2}\\.$", "123."), None);
        assert!(caps("^[v=\\s]*1$", "v= 1").is_some());
        assert!(caps("^[a-zA-Z0-9-]+$", "a-Z9").is_some());
    }

    #[test]
    fn empty_iteration_ends_a_repeat() {
        // An iteration that matches empty once the minimum is met is
        // rejected, so `(?:a|)*` can't loop on the empty branch.
        assert_eq!(
            caps("^(?:a|)*b$", "aab").unwrap()[0].as_deref(),
            Some("aab")
        );
        assert_eq!(caps("^(?:a|)*b$", "b").unwrap()[0].as_deref(), Some("b"));
        assert!(caps("^(?:a|)*b$", "aac").is_none());
        // The empty branch is rejected as an iteration, so `a` is tried (JS: "aa").
        assert_eq!(caps("(?:|a)*", "aa").unwrap()[0].as_deref(), Some("aa"));
    }

    #[test]
    fn replace_all_steps_over_empty_matches() {
        let p = Pattern::new("x*").unwrap();
        assert_eq!(p.replace_all("abxc", |_| "-".to_string()), "-a-b--c-");
        let p = Pattern::new("(\\s{0,1})((?:<|>)?=?)\\s{0,1}(\\d)").unwrap();
        assert_eq!(
            p.replace_all("a >= 1 < 2", |c| format!(
                "{}{}{}",
                c.str(1),
                c.str(2),
                c.str(3)
            )),
            "a >=1 <2"
        );
    }

    #[test]
    fn unsupported_syntax_is_refused() {
        for bad in ["a.b", "[^a]", "a*?", "\\w", "(a", "a{1,"] {
            assert!(Pattern::new(bad).is_err(), "{bad}");
        }
    }
}
