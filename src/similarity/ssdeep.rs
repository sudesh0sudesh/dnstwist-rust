// Compatible with the ppdeep fallback used by dnstwist. See UPSTREAM-NOTICE.md.
const MIN_BLOCK: usize = 3;
const BLOCK_LEN: usize = 64;
const WINDOW: usize = 7;
const INITIAL: u8 = 0x27;

struct Digest {
    block: usize,
    chunks: [Vec<u8>; 2],
}

pub(super) fn compare(first: &[u8], second: &[u8]) -> Option<u32> {
    let first = digest(first)?;
    let second = digest(second)?;
    let [small, large] = &first.chunks;
    let [other_small, other_large] = &second.chunks;
    let comparison = if first.block == second.block {
        if small == other_small {
            100
        } else {
            score(small, other_small, first.block).max(score(large, other_large, first.block * 2))
        }
    } else if first.block == second.block * 2 {
        score(small, other_large, first.block)
    } else if first.block * 2 == second.block {
        score(large, other_small, second.block)
    } else {
        0
    };
    Some(comparison as u32)
}

fn digest(bytes: &[u8]) -> Option<Digest> {
    let mut block = MIN_BLOCK;
    while block * BLOCK_LEN < bytes.len() {
        block *= 2;
    }
    loop {
        let mut roll = RollingHash::default();
        let mut chunks = [
            Vec::with_capacity(BLOCK_LEN),
            Vec::with_capacity(BLOCK_LEN / 2),
        ];
        let mut current = [INITIAL; 2];
        let mut trailing = [None; 2];
        let mut sum = 0;
        for &byte in bytes {
            for hash in &mut current {
                *hash = (hash.wrapping_mul(19) ^ byte) & 63;
            }
            sum = roll.push(byte);
            for (index, size) in [block, block * 2].into_iter().enumerate() {
                if sum % size == size - 1 {
                    if chunks[index].len() < BLOCK_LEN / (index + 1) - 1 {
                        chunks[index].push(current[index]);
                        current[index] = INITIAL;
                        trailing[index] = None;
                    } else {
                        trailing[index] = Some(current[index]);
                    }
                }
            }
        }
        if block > MIN_BLOCK && chunks[0].len() < BLOCK_LEN / 2 {
            block /= 2;
            continue;
        }
        for (index, chunk) in chunks.iter_mut().enumerate() {
            chunk.extend(if sum != 0 {
                Some(current[index])
            } else {
                trailing[index]
            });
        }
        if chunks.iter().all(Vec::is_empty) {
            return None;
        }
        for chunk in &mut chunks {
            let mut previous = None;
            let mut count = 0;
            chunk.retain(|&value| {
                count = if previous == Some(value) {
                    count + 1
                } else {
                    1
                };
                previous = Some(value);
                count <= 3
            });
        }
        return Some(Digest { block, chunks });
    }
}

#[derive(Default)]
struct RollingHash {
    window: [u32; WINDOW],
    position: usize,
    sum: u32,
    weighted: u32,
    shifted: u32,
}

impl RollingHash {
    fn push(&mut self, byte: u8) -> usize {
        let byte = u32::from(byte);
        self.weighted = self.weighted - self.sum + WINDOW as u32 * byte;
        self.sum = self.sum + byte - self.window[self.position];
        self.window[self.position] = byte;
        self.position = (self.position + 1) % WINDOW;
        self.shifted = (self.shifted << 5) ^ byte;
        (self.sum + self.weighted).wrapping_add(self.shifted) as usize
    }
}

fn score(first: &[u8], second: &[u8], block: usize) -> usize {
    if !first
        .windows(WINDOW)
        .any(|chunk| second.windows(WINDOW).any(|other| chunk == other))
    {
        return 0;
    }
    let mut previous: Vec<_> = (0..=second.len()).collect();
    let mut current = vec![0; previous.len()];
    for (row, left) in first.iter().enumerate() {
        current[0] = row + 1;
        for (column, right) in second.iter().enumerate() {
            current[column + 1] = (current[column] + 1)
                .min(previous[column + 1] + 1)
                .min(previous[column] + usize::from(left != right));
        }
        std::mem::swap(&mut previous, &mut current);
    }
    let distance = previous[second.len()] * BLOCK_LEN / (first.len() + second.len());
    (100 - 100 * distance / BLOCK_LEN).min(block / MIN_BLOCK * first.len().min(second.len()))
}
