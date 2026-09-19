use p256::{
    ecdsa::{SigningKey, Signature, signature::Signer},
    elliptic_curve::Generate,
};
use p256::ecdsa::{VerifyingKey, signature::Verifier};
use sha2::{Sha256, Digest};

use std::fs::File;
use std::io::Write;
use std::io::Read;

use anyhow::Result;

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

pub struct Authority {
    pub signing_key: SigningKey,
}

impl Authority {
    pub fn load() -> Result<Self> {
        let mut file = File::open("../keys/authority_key.bin")?;
        let mut array = [0u8;32];
        file.read_exact(&mut array);
        let signing_key = SigningKey::from_slice(&array)?;

        Ok(Self{
            signing_key: signing_key
        })
    }

    pub fn verifying_key(&self) -> VerifyingKey {
        *self.signing_key.verifying_key()
    }

    pub fn sign(&self, message: &[u8]) -> Signature {
        self.signing_key.sign(message)
    }
}

// pub fn sign_and_verify(message: &[u8])-> bool{
//     let authority = Authority::new();
//     let signature = authority.sign(message);
//     match authority.verifying_key().verify(message, &signature){
//         Ok(_)=>true,
//         Err(_)=>false
//     }
// }

pub fn generate_signing_key()-> Result<()>{
    let key = SigningKey::generate();
    println!("{:?}",key.to_bytes());

    let mut buf = Vec::new();

    buf.extend_from_slice(&key.to_bytes());

    let mut file = File::create("../keys/authority_key.bin")?;

    file.write_all(&buf)?;

    Ok(())
}




fn main() -> Result<()>{
    println!("Hello, world!");
    // sign_and_verify(b"test");

    // generate_signing_key();
    let authority = Authority::load()?;

    println!("{:?}",authority.signing_key.to_bytes());

    Ok(())
}
