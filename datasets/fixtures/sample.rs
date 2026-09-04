fn delta_encode(values: &[u32]) -> Vec<u32> {
    let mut previous = 0;
    values
        .iter()
        .map(|&value| {
            let delta = value.wrapping_sub(previous);
            previous = value;
            delta
        })
        .collect()
}

fn main() {
    let values = [10, 11, 13, 16, 20, 25, 31, 38];
    println!("{:?}", delta_encode(&values));
}
