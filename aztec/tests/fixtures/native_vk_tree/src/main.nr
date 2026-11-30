// Independent native Noir computation of the v6 whitelist's three VK leaves and root.
use poseidon::poseidon2::Poseidon2;
fn main(vks: [[Field; 115]; 3]) -> pub [Field; 4] {
    let leaves = [
        Poseidon2::hash(vks[0], 115), Poseidon2::hash(vks[1], 115), Poseidon2::hash(vks[2], 115),
    ];
    let mut layer = [0; 16];
    for i in 0..3 { layer[i] = leaves[i]; }
    for depth in 0..4 {
        let width = 8 >> depth;
        for i in 0..width { layer[i] = Poseidon2::hash([layer[i * 2], layer[i * 2 + 1]], 2); }
    }
    [leaves[0], leaves[1], leaves[2], layer[0]]
}
