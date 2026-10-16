use sha256::digest;

pub struct Date{
    pub day: u32,
    pub month: u32,
    pub year: u32
}




fn main(dob: Date, threshold_date: pub Date, message_hash: [u8;32], document_id: u32, name: [u8;32], country_id: u32, pub_key_x : pub [u8;32], pub_key_y : pub [u8;32], signature : [u8;64]) -> pub (u32,u32,u32){
    // message check
    let mut message: [u8;52] = [0;52]; // document_id (4 bytes) + name (32 bytes) + dob (4+4+4 bytes) + country code (4bytes)
    let document_id_bytes: [u8; 4] = (document_id as Field).to_le_bytes();
    for i in 0..4{
        message[i] = document_id_bytes[i];
    }

    for i in 0..32{
        message[4+i] = name[i];
    }

    let birthday_bytes: [u8; 4] = (dob.day as Field).to_le_bytes();
    for i in 0..4{
        message[36+i] = birthday_bytes[i];
    }

    let birthmonth_bytes: [u8; 4] = (dob.month as Field).to_le_bytes();
    for i in 0..4{
        message[40+i] = birthmonth_bytes[i];
    }

    let birthyear_bytes: [u8; 4] = (dob.year as Field).to_le_bytes();
    for i in 0..4{
        message[44+i] = birthyear_bytes[i];
    }

    let country_id_bytes: [u8; 4] = (country_id as Field).to_le_bytes();
    for i in 0..4{
        message[48+i] = country_id_bytes[i];
    }


    let computed_message_hash: [u8; 32] = digest(message);

    assert(message_hash==computed_message_hash);


    //signature check
    let valid_signature = std::ecdsa_secp256r1::verify_signature(pub_key_x, pub_key_y, signature, message_hash);
    assert(valid_signature);

   (dob.year, dob.month, dob.day)

}

#[test]
fn test_main() {
    let dob = Date { day: 1, month: 1, year: 2000 };
    let threshold_date = Date { day: 1, month: 1, year: 2008 };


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

    let revealed_date: (u32,u32,u32) = main(dob, threshold_date, message_hash, document_id, name, country_id,pub_key_x,pub_key_y,signature);

    assert(revealed_date==(2000,1,1));
}

#[test]
fn test_ne_revealed_date() {
    let dob = Date { day: 1, month: 1, year: 2000 };
    let threshold_date = Date { day: 1, month: 1, year: 2008 };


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

    let revealed_date: (u32,u32,u32) = main(dob, threshold_date, message_hash, document_id, name, country_id,pub_key_x,pub_key_y,signature);

    assert(revealed_date!=(2011,11,11));
}
