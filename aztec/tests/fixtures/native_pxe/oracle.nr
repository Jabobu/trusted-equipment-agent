#[oracle(getSqrt)]
unconstrained fn sqrt(input: [Field; 2]) -> [Field; 2] {}
fn main(input: [Field; 2]) -> pub [Field; 2] {
    let result = unsafe { sqrt(input) };
    assert(result[0] * result[0] == input[0]);
    assert(result[1] * result[1] == input[1]);
    result
}
