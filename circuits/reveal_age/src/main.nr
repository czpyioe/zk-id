use card_lib::{Date, assert_signed_card, assert_nullfier_hash};

fn main(dob: Date, message_hash: [u8;32], document_id: u32, name: [u8;32], country_id: u32, pub_key_x : pub [u8;32], pub_key_y : pub [u8;32], signature : [u8;64], card_secret: [u8;32], service_id: pub u32, nullifier: pub [u8;32], expiration_nonce: pub u32) -> pub (u32,u32,u32){
    assert_signed_card(document_id, name, dob, country_id,card_secret, message_hash, pub_key_x, pub_key_y, signature);

    assert_nullfier_hash(nullifier,card_secret,service_id);

    (dob.year, dob.month, dob.day)
}

#[test]
fn test_main() {
    let dob = Date { day: 1, month: 1, year: 2000 };


    let document_id: u32 = 12345;
    // "Test" (84, 101, 115, 116) zero-padded to 32 bytes
    let name: [u8; 32] = [
        84, 101, 115, 116, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
        0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
    ];
    let country_id: u32 = 250; // France


    let card_secret = [1u8;32];

    let service_id = 1u32;

    let nullfier = [15, 99, 124, 63, 209, 213, 253, 10, 77, 92, 39, 57, 67, 248, 47, 46, 81, 134, 204, 208, 65, 83, 125, 129, 246, 111, 130, 37, 214, 167, 6, 156];

    // sha256 of document_id(LE u32) || name(32 bytes) || dob.day/month/year(LE u32) || country_id(LE u32) || card secret(32 bytes)
    let message_hash: [u8; 32] = [12, 172, 37, 162, 55, 74, 165, 66, 60, 14, 171, 6, 178, 247, 170, 119, 83, 46, 154, 116, 207, 237, 71, 190, 105, 192, 71, 158, 185, 229, 189, 50];

    let pub_key_x: [u8;32] = [188, 25, 185, 141, 190, 64, 44, 97, 122, 173, 54, 202, 64, 88, 68, 53, 110, 161, 220, 112, 170, 126, 108, 166, 136, 51, 201, 53, 127, 215, 22, 79];
    let pub_key_y: [u8;32] = [52, 138, 138, 184, 77, 138, 128, 175, 237, 192, 134, 101, 184, 194, 222, 44, 247, 43, 142, 94, 51, 156, 118, 181, 138, 76, 194, 226, 137, 81, 202, 194];

    let signature: [u8; 64] = [217, 95, 28, 98, 240, 35, 165, 1, 222, 223, 138, 170, 96, 59, 120, 129, 173, 119, 93, 16, 124, 47, 254, 193, 93, 247, 243, 21, 242, 198, 128, 49, 93, 22, 183, 184, 110, 14, 102, 246, 14, 115, 69, 144, 42, 98, 144, 125, 239, 166, 8, 59, 24, 130, 134, 49, 86, 66, 111, 70, 83, 12, 65, 23];


    let revealed_date: (u32,u32,u32) = main(dob, message_hash, document_id, name, country_id,pub_key_x,pub_key_y,signature,card_secret,service_id,nullfier,123);

    assert(revealed_date==(2000,1,1));
}

#[test]
fn test_ne_revealed_date() {
    let dob = Date { day: 1, month: 1, year: 2000 };


    let document_id: u32 = 12345;
    // "Test" (84, 101, 115, 116) zero-padded to 32 bytes
    let name: [u8; 32] = [
        84, 101, 115, 116, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
        0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
    ];
    let country_id: u32 = 250; // France


    let card_secret = [1u8;32];

    let service_id = 1u32;

    let nullfier = [15, 99, 124, 63, 209, 213, 253, 10, 77, 92, 39, 57, 67, 248, 47, 46, 81, 134, 204, 208, 65, 83, 125, 129, 246, 111, 130, 37, 214, 167, 6, 156];

    // sha256 of document_id(LE u32) || name(32 bytes) || dob.day/month/year(LE u32) || country_id(LE u32) || card secret(32 bytes)
    let message_hash: [u8; 32] = [12, 172, 37, 162, 55, 74, 165, 66, 60, 14, 171, 6, 178, 247, 170, 119, 83, 46, 154, 116, 207, 237, 71, 190, 105, 192, 71, 158, 185, 229, 189, 50];

    let pub_key_x: [u8;32] = [188, 25, 185, 141, 190, 64, 44, 97, 122, 173, 54, 202, 64, 88, 68, 53, 110, 161, 220, 112, 170, 126, 108, 166, 136, 51, 201, 53, 127, 215, 22, 79];
    let pub_key_y: [u8;32] = [52, 138, 138, 184, 77, 138, 128, 175, 237, 192, 134, 101, 184, 194, 222, 44, 247, 43, 142, 94, 51, 156, 118, 181, 138, 76, 194, 226, 137, 81, 202, 194];

    let signature: [u8; 64] = [217, 95, 28, 98, 240, 35, 165, 1, 222, 223, 138, 170, 96, 59, 120, 129, 173, 119, 93, 16, 124, 47, 254, 193, 93, 247, 243, 21, 242, 198, 128, 49, 93, 22, 183, 184, 110, 14, 102, 246, 14, 115, 69, 144, 42, 98, 144, 125, 239, 166, 8, 59, 24, 130, 134, 49, 86, 66, 111, 70, 83, 12, 65, 23];


    let revealed_date: (u32,u32,u32) = main(dob, message_hash, document_id, name, country_id,pub_key_x,pub_key_y,signature,card_secret,service_id,nullfier,123);

    assert(revealed_date!=(2011,11,11));
}
