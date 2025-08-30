use std::time::{SystemTime, UNIX_EPOCH};

struct SplitMix64 { state: u64 }

impl SplitMix64 {
    fn new(seed: u64) -> Self { Self { state: seed } }
    fn next_u64(&mut self) -> u64 {
        let mut z = self.state.wrapping_add(0x9E3779B97F4A7C15);
        self.state = z;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58476D1CE4E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D049BB133111EB);
        z ^ (z >> 31)
    }
}

fn mod_mul(a: u64, b: u64, m: u64) -> u64 {
    ((a as u128 * b as u128) % m as u128) as u64
}

fn mod_pow(mut a: u64, mut e: u64, m: u64) -> u64 {
    let mut res: u64 = 1 % m;
    a %= m;
    while e > 0 {
        if e & 1 == 1 {
            res = mod_mul(res, a, m);
        }
        a = mod_mul(a, a, m);
        e >>= 1;
    }
    res
}

fn is_prime(n: u64) -> bool {
    if n < 2 { return false }
    const SMALL_PRIMES: [u64; 12] = [2,3,5,7,11,13,17,19,23,29,31,37];
    for &p in SMALL_PRIMES.iter() {
        if n == p { return true }
        if n % p == 0 { return false }
    }
    let d = n - 1;
    let mut s = 0u32;
    let mut d_odd = d;
    while d_odd & 1 == 0 {
        s += 1;
        d_odd >>= 1;
    }
    let bases: [u64; 7] = [2, 325, 9375, 28178, 450775, 9780504, 1795265022];
    for &a in bases.iter() {
        if a % n == 0 { continue }
        let mut x = mod_pow(a % n, d_odd, n);
        if x == 1 || x == n - 1 { continue }
        let mut composite = true;
        for _ in 1..s {
            x = mod_mul(x, x, n);
            if x == n - 1 { composite = false; break }
        }
        if composite { return false }
    }
    true
}

pub fn rnd_p(seed: i64) -> u64 {
    let used_seed: u64 = if seed == 0 {
        let now = SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_nanos();
        (now as u64).wrapping_add(0xC0FFEEu64)
    } else {
        seed as u64
    };
    let mut rng = SplitMix64::new(used_seed.wrapping_add(0x9E3779B97F4A7C15));
    loop {
        let mut cand = rng.next_u64();
        cand |= 1u64;
        cand |= 1u64 << 63;
        if is_prime(cand) { return cand }
    }
}
