use card_lib::{assert_nullfier_hash, assert_signed_card, Date};

global EU_LEN: u32 = 27;

// EU member states, ISO 3166-1 numeric codes (used by tests; the real list is passed as a public input)
global EU_COUNTRIES: [u32; EU_LEN] = [
    40, 56, 100, 191, 196, 203, 208, 233, 246, 250, 276, 300, 348, 372, 380, 428, 440, 442, 470,
    528, 616, 620, 642, 703, 705, 724, 752,
];

fn assert_country_in_set(country_id: u32, allowed_countries: [u32; EU_LEN]) {
    let mut found = false;
    for i in 0..EU_LEN {
        found = found | (country_id == allowed_countries[i]);
    }
    assert(found);
}

fn main(
    dob: Date,
    threshold_date: pub Date,
    message_hash: [u8; 32],
    document_id: u32,
    name: [u8; 32],
    country_id: u32,
    pub_key_x: pub [u8; 32],
    pub_key_y: pub [u8; 32],
    signature: [u8; 64],
    eu_countries: pub [u32; EU_LEN],
    card_secret: [u8; 32],
    service_id: pub u32,
    nullifier: pub [u8; 32],
    expiration_nonce: pub u32,
) {
    // message + signature check
    assert_signed_card(
        document_id,
        name,
        dob,
        country_id,
        card_secret,
        message_hash,
        pub_key_x,
        pub_key_y,
        signature,
    );

    // age check
    let mut flag = 1; // 1 if dob after threshold_date, 0 otherwise
    if (dob.year < threshold_date.year) {
        flag = 0;
    } else if (dob.year == threshold_date.year) & (dob.month <= threshold_date.month) {
        if (dob.month < threshold_date.month) {
            flag = 0;
        } else if (dob.day <= threshold_date.day) {
            flag = 0;
        }
    }
    assert(flag == 0);

    // nationality check
    assert_country_in_set(country_id, eu_countries);

    // nullifier check
    assert_nullfier_hash(nullifier, card_secret, service_id);
}

#[test]
fn test_main() {
    let dob = Date { day: 1, month: 1, year: 2000 };
    let threshold_date = Date { day: 1, month: 1, year: 2008 };

    let document_id: u32 = 12345;
    // "Test" (84, 101, 115, 116) zero-padded to 32 bytes
    let name: [u8; 32] = [
        84, 101, 115, 116, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
        0, 0, 0, 0,
    ];
    let country_id: u32 = 250; // France

    let card_secret = [1u8; 32];

    let service_id = 1u32;

    let nullfier = [
        15, 99, 124, 63, 209, 213, 253, 10, 77, 92, 39, 57, 67, 248, 47, 46, 81, 134, 204, 208, 65,
        83, 125, 129, 246, 111, 130, 37, 214, 167, 6, 156,
    ];

    // sha256 of document_id(LE u32) || name(32 bytes) || dob.day/month/year(LE u32) || country_id(LE u32) || card secret(32 bytes)
    let message_hash: [u8; 32] = [
        12, 172, 37, 162, 55, 74, 165, 66, 60, 14, 171, 6, 178, 247, 170, 119, 83, 46, 154, 116,
        207, 237, 71, 190, 105, 192, 71, 158, 185, 229, 189, 50,
    ];

    let pub_key_x: [u8; 32] = [
        188, 25, 185, 141, 190, 64, 44, 97, 122, 173, 54, 202, 64, 88, 68, 53, 110, 161, 220, 112,
        170, 126, 108, 166, 136, 51, 201, 53, 127, 215, 22, 79,
    ];
    let pub_key_y: [u8; 32] = [
        52, 138, 138, 184, 77, 138, 128, 175, 237, 192, 134, 101, 184, 194, 222, 44, 247, 43, 142,
        94, 51, 156, 118, 181, 138, 76, 194, 226, 137, 81, 202, 194,
    ];

    let signature: [u8; 64] = [
        217, 95, 28, 98, 240, 35, 165, 1, 222, 223, 138, 170, 96, 59, 120, 129, 173, 119, 93, 16,
        124, 47, 254, 193, 93, 247, 243, 21, 242, 198, 128, 49, 93, 22, 183, 184, 110, 14, 102, 246,
        14, 115, 69, 144, 42, 98, 144, 125, 239, 166, 8, 59, 24, 130, 134, 49, 86, 66, 111, 70, 83,
        12, 65, 23,
    ];

    main(
        dob,
        threshold_date,
        message_hash,
        document_id,
        name,
        country_id,
        pub_key_x,
        pub_key_y,
        signature,
        EU_COUNTRIES,
        card_secret,
        service_id,
        nullfier,
        123,
    );
}

#[test]
fn test_eu_country_accepted() {
    assert_country_in_set(250, EU_COUNTRIES); // France
    assert_country_in_set(40, EU_COUNTRIES); // Austria (first entry)
    assert_country_in_set(752, EU_COUNTRIES); // Sweden (last entry)
}

#[test(should_fail)]
fn test_non_eu_country_rejected() {
    assert_country_in_set(840, EU_COUNTRIES); // United States
}

#[test(should_fail)]
fn test_former_eu_country_rejected() {
    assert_country_in_set(826, EU_COUNTRIES); // United Kingdom
}
