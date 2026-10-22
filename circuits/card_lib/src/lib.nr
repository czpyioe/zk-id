use sha256::digest;
use dep::poseidon::poseidon2::Poseidon2Hasher;
use std::hash::Hasher;

pub struct Date {
    pub day: u32,
    pub month: u32,
    pub year: u32,
}

pub global MESSAGE_LEN: u32 = 84;

fn write_u32_le(buf: &mut [u8; MESSAGE_LEN], offset: u32, value: u32) {
    let bytes: [u8; 4] = (value as Field).to_le_bytes();
    for i in 0..4 {
        buf[offset + i] = bytes[i];
    }
}

// document_id (4 bytes) + name (32 bytes) + dob day/month/year (4+4+4 bytes) + country code (4 bytes), little-endian
pub fn serialize_card(document_id: u32, name: [u8; 32], dob: Date, country_id: u32, card_secret: [u8; 32]) -> [u8; MESSAGE_LEN] {
    let mut message: [u8; MESSAGE_LEN] = [0; MESSAGE_LEN];
    write_u32_le(&mut message, 0, document_id);
    for i in 0..32 {
        message[4 + i] = name[i];
    }
    write_u32_le(&mut message, 36, dob.day);
    write_u32_le(&mut message, 40, dob.month);
    write_u32_le(&mut message, 44, dob.year);
    write_u32_le(&mut message, 48, country_id);
    for i in 0..32 {
        message[52 + i] = card_secret[i];
    }
    message
}

pub fn assert_signed_card(
    document_id: u32,
    name: [u8; 32],
    dob: Date,
    country_id: u32,
    card_secret: [u8; 32],
    message_hash: [u8; 32],
    pub_key_x: [u8; 32],
    pub_key_y: [u8; 32],
    signature: [u8; 64],
) {
    let message = serialize_card(document_id, name, dob, country_id,card_secret);
    let computed_message_hash: [u8; 32] = digest(message);
    assert(message_hash == computed_message_hash);

    let valid_signature = std::ecdsa_secp256r1::verify_signature(pub_key_x, pub_key_y, signature, message_hash);
    assert(valid_signature);
}


pub fn compute_nullifier_hash(card_secret: [u8; 32], service_id: Field) -> Field {
    let mut hasher = Poseidon2Hasher::default();
    hasher.write(Field::from_be_bytes(card_secret));
    hasher.write(service_id);

    let hash_result = hasher.finish();
    hash_result
}


pub fn assert_nullfier_hash(nullifier_hash: [u8;32], card_secret: [u8; 32], service_id: u32){
    let computed: Field = compute_nullifier_hash(card_secret, (service_id as Field));
    let computed_bytes: [u8; 32] = computed.to_be_bytes();
    assert(computed_bytes == nullifier_hash);
}