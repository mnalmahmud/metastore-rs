//! Memory grows with the number of paths and has no fixed limit. Open
//! descriptors do, so the number of workers follows the free slots.
use std::io;

// At serial phase transitions, ask the OS for the actual free slots. This
// also counts inherited descriptors on platforms without a mounted procfs.
// Release the probes together for the operations that immediately follow.
pub fn require_handles(root: &std::fs::File, count: usize) -> io::Result<()> {
    let _held = (0..count)
        .map(|_| root.try_clone())
        .collect::<io::Result<Vec<_>>>()?;
    Ok(())
}
/// Allow for spools and publication.
const RESERVED_HANDLES: usize = 4;
/// The object, its readable view and account lookup.
const HANDLES_PER_WORKER: usize = 4;
const MAX_WORKERS: usize = 4;
fn worker_slots(free: usize, cpus: usize) -> usize {
    let slots = free.saturating_sub(RESERVED_HANDLES) / HANDLES_PER_WORKER;
    cpus.min(slots.clamp(1, MAX_WORKERS))
}
pub fn workers(root: &std::fs::File) -> usize {
    let wanted = RESERVED_HANDLES + MAX_WORKERS * HANDLES_PER_WORKER;
    let held: Vec<_> = (0..wanted).map_while(|_| root.try_clone().ok()).collect();
    worker_slots(
        held.len(),
        std::thread::available_parallelism().map_or(1, usize::from),
    )
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn inherited_descriptors_reduce_parallelism() {
        assert_eq!(worker_slots(24, 8), 4);
        assert_eq!(worker_slots(12, 8), 2);
        assert_eq!(worker_slots(3, 8), 1);
        assert_eq!(worker_slots(0, 8), 1);
        assert_eq!(worker_slots(20, 2), 2);
    }
}
