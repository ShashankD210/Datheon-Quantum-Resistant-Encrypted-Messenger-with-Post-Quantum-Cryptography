//! Arithmetic mod q without secret-dependent branches or divisions.
pub const Q: u16 = 3329;

/// Subtract q once if a >= q (a < 2q), using a mask.
fn csub(a: u16) -> u16 {
    let t = a.wrapping_sub(Q);
    t.wrapping_add(Q & 0u16.wrapping_sub(t >> 15))
}
pub fn add(a: u16, b: u16) -> u16 {
    csub(a + b)
}
pub fn sub(a: u16, b: u16) -> u16 {
    csub(a + Q - b)
}

/// Barrett multiplication.
pub fn mul(a: u16, b: u16) -> u16 {
    let x = a as u64 * b as u64;
    let quot = (x * 1_290_167) >> 32; // floor(2^32 / q)
    csub((x - quot * Q as u64) as u16)
}
