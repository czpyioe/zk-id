use sha256::digest;

pub struct Date{
    pub day: u32,
    pub month: u32,
    pub year: u32
}


fn main(dob: Date, threshold_date: pub Date, message_hash: pub [u8;32], document_id: u32, name: [u8;32], country_id: u32, pub_key_x : pub [u8;32], pub_key_y : pub [u8;32], signature : [u8;64]) {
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

    // age check
    let mut flag = 1; // 1 if dob after threshold_date, 0 otherwise
    if (dob.year<threshold_date.year){
        flag = 0;
    }
    else if (dob.year==threshold_date.year) & (dob.month<=threshold_date.month){
        if (dob.month<threshold_date.month){
            flag = 0;
        }
        else if (dob.day<=threshold_date.day){
            flag=0;
        }
    }
    assert(flag == 0);


    //signature check
    let valid_signature = std::ecdsa_secp256r1::verify_signature(pub_key_x, pub_key_y, signature, message_hash);
    assert(valid_signature);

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
    let country_id: u32 = 1;

    // sha256 of document_id(LE u32) || name(32 bytes) || dob.day/month/year(LE u32) || country_id(LE u32)
    let message_hash: [u8; 32] = [151, 203, 108, 154, 224, 223, 206, 225, 245, 134, 108, 45, 52, 9, 29, 241, 70, 188, 7, 246, 181, 165, 139, 193, 4, 168, 152, 245, 237, 68, 80, 120];

    let pub_key_x: [u8;32] = [188, 25, 185, 141, 190, 64, 44, 97, 122, 173, 54, 202, 64, 88, 68, 53, 110, 161, 220, 112, 170, 126, 108, 166, 136, 51, 201, 53, 127, 215, 22, 79];
    let pub_key_y: [u8;32] = [52, 138, 138, 184, 77, 138, 128, 175, 237, 192, 134, 101, 184, 194, 222, 44, 247, 43, 142, 94, 51, 156, 118, 181, 138, 76, 194, 226, 137, 81, 202, 194];

    let signature: [u8; 64] = [191, 69, 103, 49, 96, 190, 22, 238, 244, 221, 172, 159, 38, 47, 232, 38,
        204, 121, 89, 12, 138, 162, 195, 243, 3, 97, 123, 162, 115, 127, 229, 43,
        117, 85, 221, 43, 139, 162, 152, 174, 200, 115, 226, 112, 233, 188, 44, 10,
        18, 151, 95, 246, 190, 25, 135, 73, 91, 88, 63, 47, 10, 35, 231, 142];

    main(dob, threshold_date, message_hash, document_id, name, country_id,pub_key_x,pub_key_y,signature);
}
