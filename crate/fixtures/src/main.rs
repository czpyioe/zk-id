use p256::{
    ecdsa::{SigningKey, Signature},
    elliptic_curve::Generate,
};
use p256::ecdsa::{VerifyingKey, signature::hazmat::{PrehashSigner, PrehashVerifier}};
use sha2::{Sha256, Digest};

use std::{fs::File, println};
use std::io::Write;
use std::io::Read;

use anyhow::Result;

use ark_bn254::Fr;
use ark_ff::{BigInteger, PrimeField};
use pso_poseidon::{Poseidon2, PoseidonError, PoseidonHasher};


pub trait CanonicalSerialize {
    fn serialize(&self, buf: &mut Vec<u8>);

    fn hash_serialization(&self) -> Vec<u8>;
}

// Fixed width for the `name` field so the serialized message has a deterministic length 
pub const NAME_LEN: usize = 32;


pub struct Date{
    pub day: u32,
    pub month: u32,
    pub year: u32
}

impl Date{
    fn new(day:u32,month:u32, year:u32)-> Self{
        Self { 
            day: day, 
            month: month, 
            year: year
        }
    }

    fn serialize(&self,buf: &mut Vec<u8>){
        buf.extend_from_slice(&self.day.to_le_bytes());
        buf.extend_from_slice(&self.month.to_le_bytes());
        buf.extend_from_slice(&self.year.to_le_bytes());
    }
}

pub struct MockCard{
    pub document_id: u32,
    pub name: String,
    pub dob: Date, // date of birth (date struct),
    pub country_code: u32, // ISO 3166-1 numeric code (e.g. 250 = France)
    pub card_secret: [u8;32],
}


impl MockCard{
    fn mock_id() -> Self{
        Self { 
            document_id: 12345, 
            name: String::from("Test"), 
            dob: Date::new(1, 1, 2000), 
            country_code: 250,
            card_secret: [1;32]
        }
    }
}

impl CanonicalSerialize for MockCard{
    fn serialize(&self, buf: &mut Vec<u8>){
        buf.extend_from_slice(&self.document_id.to_le_bytes()); // byte array in big-endian

        let name_bytes = self.name.as_bytes();
        assert!(name_bytes.len() <= NAME_LEN, "name exceeds NAME_LEN");
        let mut padded_name = [0u8; NAME_LEN];
        padded_name[..name_bytes.len()].copy_from_slice(name_bytes);
        buf.extend_from_slice(&padded_name);

        self.dob.serialize(buf);
        buf.extend_from_slice(&self.country_code.to_le_bytes());

        buf.extend_from_slice(&self.card_secret);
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
        file.read_exact(&mut array)?;
        let signing_key = SigningKey::from_slice(&array)?;

        Ok(Self{
            signing_key: signing_key
        })
    }

    pub fn verifying_key(&self) -> VerifyingKey {
        *self.signing_key.verifying_key()
    }

    pub fn sign_prehash(&self, message_hash: &[u8]) -> Result<Signature> {
        let signature: Signature = self.signing_key.sign_prehash(message_hash)?;
        Ok(signature.normalize_s())
    }
}



pub fn generate_signing_key()-> Result<()>{
    let key = SigningKey::generate();
    println!("{:?}",key.to_bytes());

    let mut buf = Vec::new();

    buf.extend_from_slice(&key.to_bytes());

    let mut file = File::create("../keys/authority_key.bin")?;

    file.write_all(&buf)?;

    Ok(())
}


pub fn compute_nullifier(card_secret: [u8; 32], service_id: u32) -> Result<[u8; 32], PoseidonError> {
    let mut poseidon2 = Poseidon2::<Fr>::new();
    let fr: Fr = poseidon2.hash(&[
        Fr::from_be_bytes_mod_order(&card_secret),
        Fr::from(service_id),
    ])?;

    let bytes: [u8; 32] = fr
        .into_bigint()
        .to_bytes_be()
        .try_into()
        .expect("Fr serializes to 32 bytes");

    Ok(bytes)
}


fn main() -> Result<()>{
    let mock_id = MockCard::mock_id();

    let hashed_id:Vec<u8> = mock_id.hash_serialization();
    

    println!("Hashed id: {:?}",hashed_id);

    let authority = Authority::load()?;

    let message_signed = authority.sign_prehash(&hashed_id)?;
    authority.verifying_key().verify_prehash(&hashed_id, &message_signed)?;

    println!("Message signed: {:?}",message_signed.to_bytes());


    println!("Public key: {:?}",authority.verifying_key().to_sec1_point(false));

    let nullifier = compute_nullifier(mock_id.card_secret,1)?;
    println!("Nullifier: {:?}",nullifier);

    println!("Card secret: {:?}",mock_id.card_secret);

    Ok(())
}
