use bounded_authority_protocol::{types::ConsumptionEntry, v1, Bounds};
#[test]
fn offline_marker_encoder() {
    let entry = ConsumptionEntry {
        chain_id: "chain".into(),
        sequence: 1,
        previous_hash: [0; 32],
        commitment: [1; 32],
    };
    assert!(v1::encode_offline_consumption_entry(&entry, &Bounds::maximum()).is_ok());
}
