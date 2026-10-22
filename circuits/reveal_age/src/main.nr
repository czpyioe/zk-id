use card_lib::{Date, assert_signed_card, assert_nullfier_hash};

fn main(dob: Date, message_hash: [u8;32], document_id: u32, name: [u8;32], country_id: u32, pub_key_x : pub [u8;32], pub_key_y : pub [u8;32], signature : [u8;64], card_secret: [u8;32], service_id: pub u32, nullifier_hash: pub [u8;32]) -> pub (u32,u32,u32){
    assert_signed_card(document_id, name, dob, country_id,card_secret, message_hash, pub_key_x, pub_key_y, signature);

    assert_nullfier_hash(nullifier_hash,card_secret,service_id);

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

    // sha256 of document_id(LE u32) || name(32 bytes) || dob.day/month/year(LE u32) || country_id(LE u32)
    let message_hash: [u8; 32] = [104, 25, 236, 229, 96, 177, 77, 148, 9, 151, 201, 219, 150, 75, 133, 172, 116, 66, 96, 138, 143, 204, 23, 173, 252, 200, 91, 136, 160, 223, 18, 131];

    let pub_key_x: [u8;32] = [188, 25, 185, 141, 190, 64, 44, 97, 122, 173, 54, 202, 64, 88, 68, 53, 110, 161, 220, 112, 170, 126, 108, 166, 136, 51, 201, 53, 127, 215, 22, 79];
    let pub_key_y: [u8;32] = [52, 138, 138, 184, 77, 138, 128, 175, 237, 192, 134, 101, 184, 194, 222, 44, 247, 43, 142, 94, 51, 156, 118, 181, 138, 76, 194, 226, 137, 81, 202, 194];

    let signature: [u8; 64] = [134, 59, 100, 8, 133, 231, 84, 170, 206, 85, 232, 144, 182, 105, 119, 101,
        161, 13, 200, 217, 145, 200, 35, 81, 7, 142, 74, 231, 235, 9, 12, 143,
        110, 184, 188, 78, 117, 74, 193, 206, 173, 176, 115, 85, 229, 244, 43, 167,
        57, 108, 224, 190, 238, 134, 135, 45, 181, 146, 86, 158, 162, 87, 187, 109];

    let revealed_date: (u32,u32,u32) = main(dob, message_hash, document_id, name, country_id,pub_key_x,pub_key_y,signature);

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

    // sha256 of document_id(LE u32) || name(32 bytes) || dob.day/month/year(LE u32) || country_id(LE u32)
    let message_hash: [u8; 32] = [104, 25, 236, 229, 96, 177, 77, 148, 9, 151, 201, 219, 150, 75, 133, 172, 116, 66, 96, 138, 143, 204, 23, 173, 252, 200, 91, 136, 160, 223, 18, 131];

    let pub_key_x: [u8;32] = [188, 25, 185, 141, 190, 64, 44, 97, 122, 173, 54, 202, 64, 88, 68, 53, 110, 161, 220, 112, 170, 126, 108, 166, 136, 51, 201, 53, 127, 215, 22, 79];
    let pub_key_y: [u8;32] = [52, 138, 138, 184, 77, 138, 128, 175, 237, 192, 134, 101, 184, 194, 222, 44, 247, 43, 142, 94, 51, 156, 118, 181, 138, 76, 194, 226, 137, 81, 202, 194];

    let signature: [u8; 64] = [134, 59, 100, 8, 133, 231, 84, 170, 206, 85, 232, 144, 182, 105, 119, 101,
        161, 13, 200, 217, 145, 200, 35, 81, 7, 142, 74, 231, 235, 9, 12, 143,
        110, 184, 188, 78, 117, 74, 193, 206, 173, 176, 115, 85, 229, 244, 43, 167,
        57, 108, 224, 190, 238, 134, 135, 45, 181, 146, 86, 158, 162, 87, 187, 109];

    let revealed_date: (u32,u32,u32) = main(dob, message_hash, document_id, name, country_id,pub_key_x,pub_key_y,signature);

    assert(revealed_date!=(2011,11,11));
}
