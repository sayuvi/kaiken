pub fn entropy(data: &[u8]) -> f64 {
    let mut counts = [0_usize; 256];
    for &byte in data {
        counts[usize::from(byte)] += 1;
    }
    let total = data.len() as f64;
    counts
        .iter()
        .filter(|&&count| count > 0)
        .map(|&count| {
            let p = count as f64 / total;
            -p * p.log2()
        })
        .sum::<f64>()
        .abs()
}

#[cfg(test)]
mod tests {
    use super::entropy;

    #[test]
    fn bounds() {
        assert_eq!(entropy(&[]), 0.0);
        assert_eq!(entropy(&[7; 64]), 0.0);
        let all: Vec<u8> = (0..=u8::MAX).collect();
        assert!((entropy(&all) - 8.0).abs() < 1e-9);
    }
}
