//! Output of running builds (ADR-0102 addendum): runners send it in chunks while a build runs;
//! the control plane keeps the end of each build's output in memory, bounded, for the deployment
//! events. Nothing is stored: the end of the log still arrives with the build's result
//! (`BuildReport.log`), which is persisted as before and is all a runner without live output
//! sends.

use std::collections::HashMap;
use std::sync::Mutex;
use std::time::{Duration, Instant};

use tokio::sync::watch;
use uuid::Uuid;

/// Most text one chunk may carry; the end of a longer one is kept.
pub const CHUNK_MAX: usize = 16 * 1024;
/// Most output taken for one build; later chunks are dropped.
pub const BUILD_MAX: u64 = 1024 * 1024;
/// End of each build's output kept in memory.
pub const TAIL: usize = 64 * 1024;
/// Most builds with output in memory; the one written to least recently goes first.
pub const MAX_BUILDS: usize = 256;
/// Output of a build no chunk arrived for this long is dropped.
pub const IDLE: Duration = Duration::from_mins(30);

/// The output of one running build.
#[derive(Debug)]
struct Output {
    /// The runner the build runs on; only it sends output.
    node: Uuid,
    deployment: Uuid,
    component: String,
    /// The kept end of the output.
    text: String,
    /// Bytes of output taken so far; `text` ends there.
    end: u64,
    /// Sequence number the next chunk should carry.
    next_seq: u64,
    /// Output is missing: dropped at the front, skipped by the runner or cut from a chunk.
    truncated: bool,
    /// No more output follows (the runner's or the control plane's limit).
    capped: bool,
    updated: Instant,
}

impl Output {
    /// Byte offset of the first kept byte.
    fn start(&self) -> u64 {
        self.end - self.text.len() as u64
    }
}

/// What a runner sent.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Chunk {
    pub seq: u64,
    pub text: String,
    pub truncated: bool,
    pub last: bool,
}

/// What a reader gets: the output since the offset it had, or all kept output (`reset`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Delta {
    pub component: String,
    /// The text replaces what the reader had (its offset is no longer kept, or it had none).
    pub reset: bool,
    pub text: String,
    /// Offset to ask from next time.
    pub end: u64,
    pub truncated: bool,
    pub capped: bool,
}

/// The output of all running builds of this control-plane instance.
#[derive(Debug)]
pub struct BuildOutputs {
    builds: Mutex<HashMap<Uuid, Output>>,
    /// Bumped on every accepted chunk; deployment streams wait on it.
    changed: watch::Sender<u64>,
}

impl Default for BuildOutputs {
    fn default() -> Self {
        Self {
            builds: Mutex::new(HashMap::new()),
            changed: watch::channel(0).0,
        }
    }
}

/// The last `max` bytes of `text`, cut at a character boundary.
fn tail(text: &str, max: usize) -> &str {
    if text.len() <= max {
        return text;
    }
    let mut cut = text.len() - max;
    while !text.is_char_boundary(cut) {
        cut += 1;
    }
    &text[cut..]
}

impl BuildOutputs {
    /// Whether output of the build is kept (else the caller checks that it runs on the runner
    /// before [`Self::start`]).
    #[must_use]
    pub fn known(&self, build: Uuid) -> bool {
        self.lock().contains_key(&build)
    }

    /// Starts keeping output of a build running on `node`.
    pub fn start(&self, build: Uuid, node: Uuid, deployment: Uuid, component: String) {
        let mut builds = self.lock();
        let now = Instant::now();
        builds.retain(|_, o| now.duration_since(o.updated) < IDLE);
        if builds.len() >= MAX_BUILDS
            && let Some(oldest) = builds
                .iter()
                .min_by_key(|(_, o)| o.updated)
                .map(|(id, _)| *id)
        {
            builds.remove(&oldest);
        }
        builds.entry(build).or_insert(Output {
            node,
            deployment,
            component,
            text: String::new(),
            end: 0,
            next_seq: 0,
            truncated: false,
            capped: false,
            updated: now,
        });
    }

    /// Takes a chunk `node` sent for a build [`Self::start`]ed before; false: take no more
    /// (unknown build, another runner's, or its limit reached).
    pub fn push(&self, build: Uuid, node: Uuid, chunk: &Chunk) -> bool {
        let mut builds = self.lock();
        let Some(output) = builds.get_mut(&build).filter(|o| o.node == node) else {
            return false;
        };
        if chunk.seq < output.next_seq {
            // A retried chunk: taken already.
            return !output.capped;
        }
        if output.capped {
            return false;
        }
        if chunk.seq > output.next_seq || chunk.truncated {
            output.truncated = true;
        }
        output.next_seq = chunk.seq + 1;
        output.updated = Instant::now();
        let mut text = tail(&chunk.text, CHUNK_MAX);
        if text.len() < chunk.text.len() {
            output.truncated = true;
        }
        let room = usize::try_from(BUILD_MAX - output.end).unwrap_or(usize::MAX);
        if text.len() > room {
            let mut cut = room;
            while !text.is_char_boundary(cut) {
                cut -= 1;
            }
            text = &text[..cut];
            output.capped = true;
        }
        output.text.push_str(text);
        output.end += text.len() as u64;
        if output.text.len() > TAIL {
            let kept = tail(&output.text, TAIL).len();
            output.text.drain(..output.text.len() - kept);
            output.truncated = true;
        }
        if chunk.last || output.end >= BUILD_MAX {
            output.capped = true;
        }
        let capped = output.capped;
        drop(builds);
        self.changed.send_modify(|n| *n = n.wrapping_add(1));
        !capped
    }

    /// Drops the output of a build (it finished; its log is stored).
    pub fn finish(&self, build: Uuid) {
        if self.lock().remove(&build).is_some() {
            self.changed.send_modify(|n| *n = n.wrapping_add(1));
        }
    }

    /// Output of a deployment's running builds since `from` (offset per build, as returned in
    /// [`Delta::end`]); only builds with something new.
    #[must_use]
    pub fn since(&self, deployment: Uuid, from: &HashMap<Uuid, u64>) -> Vec<(Uuid, Delta)> {
        let builds = self.lock();
        let mut deltas: Vec<(Uuid, Delta)> = builds
            .iter()
            .filter(|(_, o)| o.deployment == deployment)
            .filter_map(|(id, o)| {
                let (reset, text) = match from.get(id) {
                    Some(&at) if at >= o.start() && at <= o.end => {
                        if at == o.end {
                            return None;
                        }
                        let skip = usize::try_from(at - o.start()).ok()?;
                        (false, o.text.get(skip..)?.to_owned())
                    }
                    _ => (true, o.text.clone()),
                };
                Some((
                    *id,
                    Delta {
                        component: o.component.clone(),
                        reset,
                        text,
                        end: o.end,
                        truncated: o.truncated,
                        capped: o.capped,
                    },
                ))
            })
            .collect();
        deltas.sort_by(|a, b| a.1.component.cmp(&b.1.component));
        deltas
    }

    /// Changes whenever output arrives or a build finishes.
    #[must_use]
    pub fn subscribe(&self) -> watch::Receiver<u64> {
        self.changed.subscribe()
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, HashMap<Uuid, Output>> {
        self.builds
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const NODE: Uuid = Uuid::from_u128(7);

    fn chunk(seq: u64, text: &str) -> Chunk {
        Chunk {
            seq,
            text: text.into(),
            ..Chunk::default()
        }
    }

    #[test]
    fn readers_get_what_is_new() {
        let outputs = BuildOutputs::default();
        let (build, deployment) = (Uuid::new_v4(), Uuid::new_v4());
        assert!(
            !outputs.push(build, NODE, &chunk(0, "lost\n")),
            "not started"
        );
        outputs.start(build, NODE, deployment, "web".into());
        assert!(
            !outputs.push(build, Uuid::new_v4(), &chunk(0, "x")),
            "another runner"
        );
        assert!(outputs.push(build, NODE, &chunk(0, "#1 load\n")));
        let mut from = HashMap::new();
        let first = outputs.since(deployment, &from);
        assert_eq!(first.len(), 1);
        assert!(first[0].1.reset);
        assert_eq!(first[0].1.text, "#1 load\n");
        from.insert(build, first[0].1.end);
        assert_eq!(outputs.since(deployment, &from), Vec::new());
        assert!(outputs.push(build, NODE, &chunk(1, "#2 run\n")));
        assert!(
            outputs.push(build, NODE, &chunk(1, "#2 run\n")),
            "a retry is ignored"
        );
        let next = outputs.since(deployment, &from);
        assert!(!next[0].1.reset);
        assert_eq!(next[0].1.text, "#2 run\n");
        assert!(!next[0].1.truncated);
        assert_eq!(outputs.since(Uuid::new_v4(), &HashMap::new()), Vec::new());
        outputs.finish(build);
        assert_eq!(outputs.since(deployment, &HashMap::new()), Vec::new());
    }

    #[test]
    fn output_is_bounded() {
        let outputs = BuildOutputs::default();
        let (build, deployment) = (Uuid::new_v4(), Uuid::new_v4());
        outputs.start(build, NODE, deployment, "web".into());
        // A chunk over the limit keeps its end.
        let long = format!("{}é", "x".repeat(CHUNK_MAX));
        assert!(outputs.push(build, NODE, &chunk(0, &long)));
        let d = &outputs.since(deployment, &HashMap::new())[0].1;
        assert!(d.truncated);
        assert!(d.text.len() <= CHUNK_MAX && d.text.ends_with('é'));
        // The kept tail stays at most TAIL bytes; an old offset gets everything kept again.
        let mut seq = 1;
        while outputs.push(build, NODE, &chunk(seq, &"y".repeat(CHUNK_MAX))) {
            seq += 1;
        }
        let d = &outputs.since(deployment, &HashMap::from([(build, 3)]))[0].1;
        assert!(d.reset && d.capped && d.truncated);
        assert_eq!(d.end, BUILD_MAX);
        assert_eq!(d.text.len(), TAIL);
        assert!(
            !outputs.push(build, NODE, &chunk(seq + 1, "more")),
            "capped"
        );
    }

    #[test]
    fn gaps_and_the_last_chunk_are_marked() {
        let outputs = BuildOutputs::default();
        let (build, deployment) = (Uuid::new_v4(), Uuid::new_v4());
        outputs.start(build, NODE, deployment, "api".into());
        assert!(outputs.push(build, NODE, &chunk(2, "late\n")));
        assert!(outputs.since(deployment, &HashMap::new())[0].1.truncated);
        let last = Chunk {
            seq: 3,
            last: true,
            ..Chunk::default()
        };
        assert!(!outputs.push(build, NODE, &last));
        assert!(outputs.since(deployment, &HashMap::new())[0].1.capped);
    }

    #[test]
    fn the_number_of_builds_is_bounded() {
        let outputs = BuildOutputs::default();
        let deployment = Uuid::new_v4();
        let first = Uuid::new_v4();
        outputs.start(first, NODE, deployment, "c".into());
        std::thread::sleep(Duration::from_millis(2));
        for _ in 0..MAX_BUILDS {
            outputs.start(Uuid::new_v4(), NODE, deployment, "c".into());
        }
        assert!(!outputs.known(first));
    }
}
