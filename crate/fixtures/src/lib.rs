use p256::{
    ecdsa::{SigningKey, Signature, signature::Signer},
    elliptic_curve::Generate,
};
use p256::ecdsa::{VerifyingKey, signature::Verifier};



pub fn sign_and_verify()-> bool{
    let signing_key = SigningKey::generate();
    let verifying_key_bytes = signing_key.verifying_key().to_sec1_point(false);

    let message = b"zk-id";
    let signature: Signature = signing_key.sign(message);
    let verifying_key = VerifyingKey::from_sec1_bytes(verifying_key_bytes.as_ref()).unwrap();
    match verifying_key.verify(message, &signature){
        Ok(_)=>true,
        Err(_)=>false
    }
}


pub struct MockCard{
    pub document_id: u32,
    pub name: String,
    pub dob: u32, // date of birth (timestamp),
    pub country_code: [u8; 2], // ISO 3166-1
}


pub fn sign_card(card:MockCard)-> Signature


#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn it_works() {
        assert!(sign_and_verify());
    }
}
