use p256::{
    ecdsa::{SigningKey, Signature, signature::Signer},
    elliptic_curve::Generate,
};
use p256::ecdsa::{VerifyingKey, signature::Verifier};
use sha2::{Sha256, Digest};


pub trait CanonicalSerialize {
    fn serialize(&self, buf: &mut Vec<u8>);

    fn hash_serialization(&self) -> Vec<u8>;
}


pub struct MockCard{
    pub document_id: u32,
    pub name: String,
    pub dob: u32, // date of birth (timestamp),
    pub country_code: u32, // id per country
}


impl CanonicalSerialize for MockCard{
    fn serialize(&self, buf: &mut Vec<u8>){
        buf.extend_from_slice(&self.document_id.to_le_bytes()); // byte array in big-endian
        buf.extend_from_slice(&self.name.as_bytes());
        buf.extend_from_slice(&self.dob.to_le_bytes());
        buf.extend_from_slice(&self.country_code.to_le_bytes());
    }

    fn hash_serialization(&self)-> Vec<u8>{
        let mut buf = Vec::new();
        self.serialize(&mut buf);
        let hash = Sha256::digest(buf);
        hash.to_vec()
    }
}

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




#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn it_works() {
        assert!(sign_and_verify());
    }
}
