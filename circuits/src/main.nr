use sha256::digest;

pub struct Date{
    pub day: u32,
    pub month: u32,
    pub year: u32
}


fn main(dob: Date, threshold_date: pub Date, message_hash: pub [u8;32], document_id: u32, name: [u8;32], country_id: u32) {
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
    let message_hash: [u8; 32] = [
        151, 203, 108, 154, 224, 223, 206, 225, 245, 134, 108, 45, 52, 9, 29, 241,
        70, 188, 7, 246, 181, 165, 139, 193, 4, 168, 152, 245, 237, 68, 80, 120,
    ];

    main(dob, threshold_date, message_hash, document_id, name, country_id);
}
